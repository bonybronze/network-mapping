//! 进程内系统资源明细缓存。
//!
//! 历史趋势由 PostgreSQL 的 `system_status` 聚合提供；这里只保留仪表盘近期请求所需的
//! 完整快照，并使用固定容量避免服务长时间运行后无界增长。

use tokio::sync::watch;

use crate::system_resources::SystemResource;

#[derive(Clone)]
pub struct SystemResourceCache {
    latest: watch::Sender<Option<SystemResource>>,
}

impl Default for SystemResourceCache {
    fn default() -> Self {
        Self {
            latest: watch::channel(None).0,
        }
    }
}

impl SystemResourceCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// 替换为最新的完整快照。
    pub fn record(&self, resource: SystemResource) {
        if resource.create_at.is_none() {
            return;
        }
        self.latest.send_replace(Some(resource));
    }

    pub fn latest(&self) -> Option<SystemResource> {
        self.latest.borrow().clone()
    }

    /// Subscribers receive the existing sampler's latest value without sampling again.
    pub fn subscribe(&self) -> watch::Receiver<Option<SystemResource>> {
        self.latest.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        system_resources::DbResource, system_resources::SystemCPU, system_resources::SystemDisk,
        system_resources::SystemNetwork, system_resources::SystemRAM,
    };
    use std::collections::{BTreeMap, HashMap};

    fn resource(timestamp: i64, cpu: f32, ram: f32, disk_used: u64) -> SystemResource {
        SystemResource {
            server_run_time: 1,
            cpu: SystemCPU {
                cpu_usage: cpu,
                cpu: HashMap::new(),
            },
            ram: SystemRAM {
                total_ram: 100,
                used_ram: ram as u64,
                ram_usage: ram,
                total_swap: 0,
                use_swap: 0,
                swap_usage: 0.0,
            },
            disk: SystemDisk {
                disk_total_space: 100,
                disk_total_usage: disk_used,
                disk: HashMap::new(),
            },
            db_postgresql: DbResource::default(),
            network: SystemNetwork {
                net: BTreeMap::new(),
            },
            create_at: Some(timestamp),
        }
    }

    #[tokio::test]
    async fn subscribers_observe_latest_sample_and_ignore_unstamped_values() {
        let cache = SystemResourceCache::new();
        let mut subscriber = cache.subscribe();
        let mut invalid = resource(1, 0.0, 0.0, 0);
        invalid.create_at = None;
        cache.record(invalid);
        assert!(!subscriber.has_changed().unwrap());
        for timestamp in 1..100 {
            cache.record(resource(timestamp, 0.0, 0.0, 0));
        }
        subscriber.changed().await.unwrap();
        assert_eq!(
            subscriber.borrow_and_update().as_ref().unwrap().create_at,
            Some(99)
        );
        assert!(!subscriber.has_changed().unwrap());
    }

    #[test]
    fn newest_snapshot_is_read_from_memory() {
        let cache = SystemResourceCache::new();
        cache.record(resource(100, 10.0, 20.0, 30));
        cache.record(resource(105, 30.0, 40.0, 50));

        assert_eq!(cache.latest().unwrap().create_at, Some(105));
    }
}
