//! Bound compilation CPU concurrency and retain useful catalogues without bulk eviction.
use super::{Policy, hash, selector::Catalogue};
use crate::{config::AutomaticTargetConfig, maxmind::MaxMindState};
use actix_web::web;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
    time::Instant,
};
use tokio::sync::Semaphore;

pub(super) fn cache_key(
    policy: &Policy,
    global: &AutomaticTargetConfig,
    versions: &serde_json::Value,
) -> String {
    hash(&(
        (
            &policy.cidrs,
            &policy.excluded_cidrs,
            &policy.asns,
            &policy.excluded_asns,
            &policy.locations,
            &policy.excluded_locations,
            policy.ipv4_task_prefix,
            policy.ipv6_task_prefix,
        ),
        (
            &global.authorized_cidrs,
            &global.ipv6_authorized_cidrs,
            &global.excluded_cidrs,
            &global.ipv6_excluded_cidrs,
        ),
        versions,
    ))
}

struct Entry {
    catalogue: Arc<Catalogue>,
    used: u64,
    bytes: usize,
}
pub(crate) struct CatalogueCache {
    entries: HashMap<String, Entry>,
    clock: u64,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}
impl Default for CatalogueCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            bytes: 0,
            max_entries: 256,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}
impl CatalogueCache {
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
    pub(super) fn get(&mut self, key: &str) -> Option<Arc<Catalogue>> {
        self.clock = self.clock.wrapping_add(1);
        let entry = self.entries.get_mut(key)?;
        entry.used = self.clock;
        Some(entry.catalogue.clone())
    }
    fn weight(key: &str, c: &Catalogue) -> usize {
        key.len()
            + c.blocks.capacity() * std::mem::size_of::<ipnet::IpNet>()
            + c.index_bytes()
            + c.total_tasks.capacity()
            + c.total_addresses.capacity()
            + c.snapshot.capacity()
            + c.data_versions.to_string().len()
            + 512
    }
    pub(super) fn insert(&mut self, key: String, catalogue: Arc<Catalogue>) {
        let bytes = Self::weight(&key, &catalogue);
        if bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.bytes -= old.bytes;
        }
        while self.entries.len() >= self.max_entries || self.bytes + bytes > self.max_bytes {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes -= old.bytes;
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.bytes += bytes;
        self.entries.insert(
            key,
            Entry {
                catalogue,
                used: self.clock,
                bytes,
            },
        );
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

static COMPILE_GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();

async fn bounded<T: Send + 'static>(
    gate: Arc<Semaphore>,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    bounded_with_cooldown(gate, job, tokio::time::sleep).await
}

async fn bounded_with_cooldown<T, F, Fut>(
    gate: Arc<Semaphore>,
    job: impl FnOnce() -> T + Send + 'static,
    cooldown: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(std::time::Duration) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let waiting_started = Instant::now();
    let permit = gate
        .acquire_owned()
        .await
        .map_err(|_| "目标范围编译服务不可用")?;
    let queue_time = waiting_started.elapsed();
    let (reply, response) = tokio::sync::oneshot::channel();
    // Detaching this coordinator on request cancellation preserves both the
    // blocking job's permit and its idle interval. Work stays off async threads.
    tokio::spawn(async move {
        let dispatched = Instant::now();
        let completed = tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let result = job();
            (
                result,
                permit,
                start.elapsed(),
                start.duration_since(dispatched),
            )
        })
        .await;
        let (result, permit, elapsed, blocking_queue) = match completed {
            Ok(completed) => completed,
            Err(_) => {
                let _ = reply.send(Err("目标范围编译失败".to_owned()));
                return;
            }
        };
        tracing::info!(
            event = "GenerationCompileCompleted",
            queue_ms = queue_time.as_secs_f64() * 1000.0,
            blocking_queue_ms = blocking_queue.as_secs_f64() * 1000.0,
            work_ms = elapsed.as_secs_f64() * 1000.0,
            cooldown_ms = elapsed.as_secs_f64() * 1000.0
        );
        // Reply immediately; CPU pacing must delay admission of the next job,
        // not delivery of an already computed catalogue to the current caller.
        let _ = reply.send(Ok(result));
        // Equal work/idle wall time bounds sustained compilation duty to <=50%
        // of one core. This is application pacing, not an OS CPU quota.
        cooldown(elapsed).await;
        drop(permit);
    });
    response.await.map_err(|_| "目标范围编译失败".to_owned())?
}

pub(super) async fn compile(
    policy: Policy,
    global: AutomaticTargetConfig,
    maxmind: web::Data<MaxMindState>,
) -> Result<Arc<Catalogue>, String> {
    // Validate freshness on every request, including cache hits. The cache is
    // owned by the immutable MMDB snapshot and expires when it is replaced.
    let versions = maxmind.generation_versions(&policy)?;
    let key = cache_key(&policy, &global, &versions);
    if let Some(catalogue) = maxmind
        .generation_catalogues
        .lock()
        .map_err(|_| "目标目录缓存不可用")?
        .get(&key)
    {
        return Ok(catalogue);
    }
    let building = maxmind.clone();
    let build_key = key.clone();
    let work = bounded(
        COMPILE_GATE
            .get_or_init(|| Arc::new(Semaphore::new(1)))
            .clone(),
        move || {
            // A preceding queued request may have already compiled this key.
            if let Some(catalogue) = building
                .generation_catalogues
                .lock()
                .map_err(|_| "目标目录缓存不可用")?
                .get(&build_key)
            {
                return Ok(catalogue);
            }
            let catalogue = Arc::new(super::selector::compile(&policy, &global, &building)?);
            building
                .generation_catalogues
                .lock()
                .map_err(|_| "目标目录缓存不可用")?
                .insert(build_key, catalogue.clone());
            building.generation_catalogue_ready.notify_waiters();
            Ok(catalogue)
        },
    );
    tokio::pin!(work);
    loop {
        // Subscribe before checking the cache. A matching builder can publish
        // while we wait for the gate, and its result must not wait for cooling.
        let ready = maxmind.generation_catalogue_ready.notified();
        if let Some(catalogue) = maxmind
            .generation_catalogues
            .lock()
            .map_err(|_| "目标目录缓存不可用")?
            .get(&key)
        {
            return Ok(catalogue);
        }
        tokio::select! {
            result = &mut work => return result?,
            _ = ready => {},
        }
        // Keep the same gate acquisition future across unrelated publications,
        // retaining FIFO admission for a genuinely different compilation.
    }
}

#[cfg(test)]
pub(super) async fn wait_for_compiler_idle() {
    if let Some(gate) = COMPILE_GATE.get() {
        drop(gate.acquire().await.unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn catalogue() -> Arc<Catalogue> {
        Arc::new(Catalogue::build(vec![], &Policy::default(), json!({})).unwrap())
    }
    #[test]
    fn lru_evicts_one_cold_entry_and_respects_memory_limit() {
        let mut c = CatalogueCache {
            max_entries: 2,
            ..Default::default()
        };
        c.insert("a".into(), catalogue());
        c.insert("b".into(), catalogue());
        assert!(c.get("a").is_some());
        c.insert("c".into(), catalogue());
        assert!(c.get("b").is_none());
        assert!(c.get("a").is_some());
        assert_eq!(c.len(), 2);
        c.max_bytes = c.bytes;
        c.insert("d".into(), catalogue());
        assert_eq!(c.len(), 2);
        assert!(c.bytes <= c.max_bytes);
        c.max_bytes = 1;
        c.insert("too-large".into(), catalogue());
        assert_eq!(
            c.len(),
            2,
            "an oversized item must not flush useful entries"
        );
        c.clear();
        assert_eq!((c.len(), c.bytes), (0, 0));
    }
    #[test]
    fn scheduling_changes_reuse_catalogue_but_selection_changes_invalidate_it() {
        let p = Policy {
            asns: vec![64512],
            ..Default::default()
        };
        let g = AutomaticTargetConfig::default();
        let v = json!({"asn":1});
        let key = cache_key(&p, &g, &v);
        let mut next = p.clone();
        next.ports = "443".into();
        next.daily_task_limit = 10;
        next.repeat_after_seconds = 60;
        assert_eq!(key, cache_key(&next, &g, &v));
        next.asns = vec![64513];
        assert_ne!(key, cache_key(&next, &g, &v));
        assert_ne!(key, cache_key(&p, &g, &json!({"asn":2})));
        let mut changed = g.clone();
        changed.authorized_cidrs = vec!["192.0.2.0/24".into()];
        assert_ne!(key, cache_key(&p, &changed, &v));
        next = p.clone();
        next.ipv4_task_prefix = 32;
        assert_ne!(key, cache_key(&next, &g, &v));
    }
    #[tokio::test]
    async fn cache_hits_bypass_compile_queue_and_authorization_changes_invalidate() {
        let data = web::Data::new(MaxMindState::from_directory("/tmp/nm-missing-mmdb"));
        let policy = Policy {
            cidrs: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let global = AutomaticTargetConfig {
            authorized_cidrs: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let first = compile(policy.clone(), global.clone(), data.clone())
            .await
            .unwrap();
        wait_for_compiler_idle().await;
        let permit = COMPILE_GATE.get().unwrap().acquire().await.unwrap();
        let hit = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            compile(policy.clone(), global.clone(), data.clone()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(Arc::ptr_eq(&first, &hit));
        drop(permit);
        let mut revoked = global;
        revoked.authorized_cidrs.clear();
        let empty = compile(policy, revoked, data).await.unwrap();
        assert_eq!(empty.task_count, 0);
        assert!(!Arc::ptr_eq(&first, &empty));
    }

    #[tokio::test]
    async fn queued_cache_miss_receives_published_result_without_releasing_gate() {
        use std::{future::Future, task::Poll};
        let data = web::Data::new(MaxMindState::from_directory("/tmp/nm-missing-mmdb"));
        let policy = Policy {
            cidrs: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let global = AutomaticTargetConfig::default();
        let key = cache_key(
            &policy,
            &global,
            &data.generation_versions(&policy).unwrap(),
        );
        let gate = COMPILE_GATE.get_or_init(|| Arc::new(Semaphore::new(1)));
        let permit = gate.acquire().await.unwrap();
        let waiting = compile(policy.clone(), global, data.clone());
        tokio::pin!(waiting);
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // An unrelated publication cannot cause an empty or incorrect result.
        data.generation_catalogue_ready.notify_waiters();
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let expected = Arc::new(Catalogue::build(vec![], &policy, json!({})).unwrap());
        data.generation_catalogues
            .lock()
            .unwrap()
            .insert(key, expected.clone());
        data.generation_catalogue_ready.notify_waiters();
        let actual = tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&actual, &expected));
        assert_eq!(gate.available_permits(), 0);
        drop(permit);
    }

    #[tokio::test]
    async fn completed_result_returns_before_cooldown_but_next_work_remains_blocked() {
        use std::time::Duration;
        let gate = Arc::new(Semaphore::new(1));
        let (finish_cooldown, cooling) = tokio::sync::oneshot::channel();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            bounded_with_cooldown(
                gate.clone(),
                || 42,
                move |_| async move {
                    let _ = cooling.await;
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(gate.available_permits(), 0);
        let (began, mut waiting) = tokio::sync::oneshot::channel();
        let other = gate.clone();
        let next = tokio::spawn(async move {
            bounded(other, move || {
                let _ = began.send(());
                84
            })
            .await
        });
        tokio::task::yield_now().await;
        assert!(matches!(
            waiting.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        finish_cooldown.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.await.unwrap().unwrap(), 84);
    }

    #[tokio::test]
    async fn cancellation_keeps_the_compile_permit_through_work_and_idle() {
        let gate = Arc::new(Semaphore::new(1));
        let other = gate.clone();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, waiting) = std::sync::mpsc::channel();
        let (done, completed) = tokio::sync::oneshot::channel();
        let (finish_cooldown, cooling) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(async move {
            bounded_with_cooldown(
                other,
                move || {
                    started.send(()).unwrap();
                    waiting.recv().unwrap();
                },
                move |_| async move {
                    let _ = done.send(());
                    let _ = cooling.await;
                },
            )
            .await
        });
        ready.await.unwrap();
        request.abort();
        assert_eq!(gate.available_permits(), 0);
        finish.send(()).unwrap();
        completed.await.unwrap();
        assert_eq!(
            gate.available_permits(),
            0,
            "idle time survives caller cancellation"
        );
        finish_cooldown.send(()).unwrap();
        let permit = tokio::time::timeout(std::time::Duration::from_secs(3), gate.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    }
}
