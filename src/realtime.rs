//! Resource-scoped, lossy invalidations. Queries remain the source of truth.
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use actix_web::{HttpRequest, HttpResponse, http::Method, web};
use deadpool_postgres::Pool;
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    admin::{UserBaseI, UserSession},
    config::DatabaseConfig,
    login::{LoginToken, SessionCheck},
};

const ROUTES: &[(&str, &str)] = &[
    ("/api/data-import/tasks/events", "imports"),
    ("/api/data-export/tasks/events", "exports"),
    ("/api/federation/runs/events", "federation"),
    ("/api/federation/runs/{id}/events", "federation"),
    ("/api/domain-discovery/jobs/events", "discovery"),
    ("/api/domain-discovery/jobs/{id}/events", "discovery"),
    ("/api/reports/events", "reports"),
    ("/api/reports/{id}/events", "reports"),
    ("/api/task/{id}/events", "tasks"),
    ("/api/inbox/events", "inbox"),
    ("/api/target-monitor/rules/events", "monitor_rules"),
    ("/api/target-monitor/changes/events", "monitor_rules"),
    (
        "/api/target-monitor/rules/{id}/runs/events",
        "monitor_rules",
    ),
    (
        "/api/target-monitor/runs/{id}/changes/events",
        "monitor_runs",
    ),
];

/// Only registered event routes inherit the corresponding query's route policy.
pub(crate) fn query_path(path: &str) -> Option<&str> {
    let base = path.strip_suffix("/events")?;
    if matches!(
        base,
        "/api/data-import/tasks"
            | "/api/data-export/tasks"
            | "/api/federation/runs"
            | "/api/domain-discovery/jobs"
            | "/api/reports"
            | "/api/target-monitor/rules"
            | "/api/target-monitor/changes"
    ) {
        return Some(base);
    }
    if [
        ("/api/target-monitor/rules/", "/runs"),
        ("/api/target-monitor/runs/", "/changes"),
    ]
    .iter()
    .any(|(prefix, suffix)| {
        base.strip_prefix(prefix)
            .and_then(|tail| tail.strip_suffix(suffix))
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    }) {
        return Some(base);
    }
    if base == "/api/inbox" {
        return Some("/api/inbox/unread-count");
    }
    [
        "/api/task/",
        "/api/reports/",
        "/api/federation/runs/",
        "/api/domain-discovery/jobs/",
    ]
    .iter()
    .any(|prefix| {
        base.strip_prefix(prefix)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    })
    .then_some(base)
}

#[derive(Clone, Debug, Deserialize)]
struct Change {
    resource: String,
    key: String,
    owner: Option<i32>,
    execution: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ResourceEvents {
    sender: broadcast::Sender<Change>,
    online: Arc<AtomicBool>,
    connections: Arc<Mutex<HashMap<i32, usize>>>,
}

impl ResourceEvents {
    pub fn new() -> Self {
        Self {
            sender: broadcast::channel(512).0,
            online: Arc::new(AtomicBool::new(false)),
            connections: Arc::default(),
        }
    }

    fn lease(&self, user: i32) -> Option<Lease> {
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if connections.values().sum::<usize>() >= 512
            || connections.get(&user).copied().unwrap_or(0) >= 8
        {
            return None;
        }
        *connections.entry(user).or_default() += 1;
        Some(Lease {
            user,
            connections: self.connections.clone(),
        })
    }

    fn availability(&self, online: bool) {
        self.online.store(online, Ordering::Release);
        let _ = self.sender.send(Change {
            resource: "*".into(),
            key: String::new(),
            owner: None,
            execution: None,
        });
    }
}

struct Lease {
    user: i32,
    connections: Arc<Mutex<HashMap<i32, usize>>>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut connections = self.connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = connections.get_mut(&self.user) {
            *count -= 1;
            if *count == 0 {
                connections.remove(&self.user);
            }
        }
    }
}

/// One dedicated LISTEN connection per process; never lease a pool connection
/// for the lifetime of a browser stream. Reconnects invalidate every observer.
pub(crate) async fn listen(database: DatabaseConfig, events: ResourceEvents) {
    let mut config = tokio_postgres::Config::new();
    config
        .host(&database.host)
        .port(database.port)
        .user(&database.username)
        .password(&database.password)
        .dbname(&database.db_name)
        .connect_timeout(Duration::from_secs(10));
    listen_connection(config, events).await;
}

async fn listen_connection(config: tokio_postgres::Config, events: ResourceEvents) {
    loop {
        if let Ok((client, mut connection)) = config.connect(tokio_postgres::NoTls).await {
            let pump = async {
                let mut messages = futures_util::stream::poll_fn(|cx| connection.poll_message(cx));
                while let Some(Ok(message)) = messages.next().await {
                    if let tokio_postgres::AsyncMessage::Notification(notification) = message {
                        if notification.channel() == "nm_resource_events" {
                            if let Ok(change) =
                                serde_json::from_str::<Change>(notification.payload())
                            {
                                let _ = events.sender.send(change);
                            }
                        }
                    }
                }
            };
            let registration = async {
                if client
                    .batch_execute("LISTEN nm_resource_events")
                    .await
                    .is_ok()
                {
                    events.availability(true);
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! { _ = pump => {}, _ = registration => {} }
        }
        events.availability(false);
        tracing::warn!(
            event = "ResourceEventListenerDisconnected",
            "资源事件监听中断，等待重连"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[derive(Clone)]
struct Scope {
    resource: &'static str,
    key: Option<String>,
    execution: Option<String>,
}

impl Scope {
    fn matches(&self, change: &Change, user: &UserBaseI) -> bool {
        if change.resource != self.resource
            || self.key.as_ref().is_some_and(|key| key != &change.key)
        {
            return false;
        }
        if self
            .execution
            .as_ref()
            .zip(change.execution.as_ref())
            .is_some_and(|(a, b)| a != b)
        {
            return false;
        }
        match self.resource {
            "inbox" | "discovery" => change.owner == Some(user.id),
            "exports" | "tasks" | "monitor_rules" | "monitor_runs" => {
                user.role == 1 || change.owner == Some(user.id)
            }
            _ => true,
        }
    }

    async fn permitted(
        &self,
        pool: &Pool,
        user: &UserBaseI,
        key: Option<&str>,
    ) -> Result<bool, ()> {
        if matches!(self.resource, "imports" | "federation" | "discovery") && user.role != 1 {
            return Ok(false);
        }
        let key = key.or(self.key.as_deref());
        let Some(key) = key else {
            return Ok(true);
        };
        let client = pool.get().await.map_err(|_| ())?;
        let result = if self.resource == "tasks" {
            client.query_one(
                "SELECT EXISTS(SELECT 1 FROM scan_task t WHERE t.task_id=$1 AND ($2=1 OR t.user_id=$3) AND ($4::TEXT IS NULL OR EXISTS(SELECT 1 FROM scan_task_execution e WHERE e.task_id=t.id AND e.execution_id=$4)))",
                &[&key, &user.role, &user.id, &self.execution],
            ).await
        } else {
            let id = Uuid::parse_str(key).map_err(|_| ())?;
            match self.resource {
                "reports" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM report_run r WHERE r.id=$1 AND ($2=1 OR (r.status='ready' AND ($3=ANY(r.recipient_ids) OR EXISTS(SELECT 1 FROM report_subscription s WHERE s.user_id=$3 AND s.period_type=r.period_type)))))",
                    &[&id, &user.role, &user.id],
                ).await,
                "monitor_rules" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM target_monitor_rule WHERE id=$1 AND deleted_at IS NULL AND ($2=1 OR created_by=$3))",
                    &[&id, &user.role, &user.id],
                ).await,
                "monitor_runs" => client.query_one(
                    "SELECT EXISTS(SELECT 1 FROM target_monitor_run run JOIN target_monitor_rule rule ON rule.id=run.rule_id WHERE run.id=$1 AND rule.deleted_at IS NULL AND ($2=1 OR rule.created_by=$3))",
                    &[&id, &user.role, &user.id],
                ).await,
                "federation" => client.query_one("SELECT EXISTS(SELECT 1 FROM federation_run WHERE id=$1)", &[&id]).await,
                "discovery" => client.query_one("SELECT EXISTS(SELECT 1 FROM domain_discovery_job WHERE id=$1 AND owner_id=$2)", &[&id, &user.id]).await,
                _ => return Ok(true),
            }
        };
        result.map(|row| row.get(0)).map_err(|_| ())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    execution_id: Option<Uuid>,
}

fn frame(name: &str) -> web::Bytes {
    web::Bytes::from(format!("event: {name}\ndata: {{}}\n\n"))
}

struct StreamState {
    events: web::Data<ResourceEvents>,
    receiver: broadcast::Receiver<Change>,
    pool: web::Data<Pool>,
    scope: Scope,
    user: UserBaseI,
    session: String,
    query_path: String,
    heartbeat: tokio::time::Interval,
    next_change: tokio::time::Instant,
    ready: bool,
    done: bool,
    _lease: Lease,
}

async fn observe(
    req: HttpRequest,
    pool: web::Data<Pool>,
    events: web::Data<ResourceEvents>,
    user: UserBaseI,
    session: UserSession,
    options: web::Query<Options>,
) -> HttpResponse {
    let template = req.match_pattern().unwrap_or_default();
    let Some((_, resource)) = ROUTES.iter().find(|(path, _)| *path == template) else {
        return HttpResponse::NotFound().finish();
    };
    let key = match req.match_info().get("id") {
        Some(id) => match Uuid::parse_str(id) {
            Ok(id) => Some(id.to_string()),
            Err(_) => return HttpResponse::BadRequest().finish(),
        },
        None => None,
    };
    if options.execution_id.is_some() && *resource != "tasks" {
        return HttpResponse::BadRequest().finish();
    }
    let scope = Scope {
        resource,
        key,
        execution: options.execution_id.map(|id| id.to_string()),
    };
    // Subscribe before checking visibility and before emitting ready.
    let receiver = events.sender.subscribe();
    match scope.permitted(&pool, &user, None).await {
        Ok(true) => {}
        Ok(false) => return HttpResponse::Forbidden().finish(),
        Err(()) => return HttpResponse::ServiceUnavailable().finish(),
    }
    if !events.online.load(Ordering::Acquire) {
        return HttpResponse::ServiceUnavailable().finish();
    }
    let Some(lease) = events.lease(user.id) else {
        return HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", "30"))
            .finish();
    };
    let state = StreamState {
        events,
        receiver,
        pool,
        scope,
        user,
        session: session.session,
        query_path: query_path(req.path()).unwrap_or_default().into(),
        heartbeat: tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        ),
        next_change: tokio::time::Instant::now(),
        ready: false,
        done: false,
        _lease: lease,
    };
    let stream = futures_util::stream::unfold(state, |mut state| async move {
        if state.done {
            return None;
        }
        if !state.ready {
            state.ready = true;
            return Some((Ok::<_, actix_web::Error>(frame("ready")), state));
        }
        loop {
            tokio::select! {
                biased;
                _ = state.heartbeat.tick() => {
                    let login = LoginToken { pool: state.pool.get_ref().clone() };
                    let name = match login.check_token(&state.session, true).await {
                        Ok(SessionCheck::Valid(auth)) => {
                            let allowed = auth.access.allows_route(&Method::GET, &state.query_path);
                            state.user = auth.user;
                            if !allowed { "forbidden" }
                            else { match state.scope.permitted(&state.pool, &state.user, None).await {
                                Ok(true)=>"heartbeat", Ok(false)=>"forbidden", Err(())=>"unavailable",
                            }}
                        },
                        Ok(SessionCheck::Rejected(_)) => "unauthorized",
                        Err(_) => "unavailable",
                    };
                    state.done = name != "heartbeat";
                    return Some((Ok(frame(name)),state));
                }
                change = state.receiver.recv() => {
                    let change = match change {
                        Ok(change) => change,
                        Err(broadcast::error::RecvError::Lagged(_)) => return Some((Ok(frame("resync_required")),state)),
                        Err(broadcast::error::RecvError::Closed) => {state.done=true; return Some((Ok(frame("unavailable")),state));},
                    };
                    if change.resource == "*" {
                        let name = if state.events.online.load(Ordering::Acquire) { "resync_required" } else { state.done=true; "unavailable" };
                        return Some((Ok(frame(name)),state));
                    }
                    if !state.scope.matches(&change, &state.user) { continue; }
                    // A report collection must not reveal unpublished/unsubscribed reports.
                    if state.scope.resource == "reports" && state.user.role != 1 {
                        match state.scope.permitted(&state.pool, &state.user, Some(&change.key)).await {
                            Ok(true)=>{}, Ok(false)=>continue,
                            Err(())=>{state.done=true; return Some((Ok(frame("unavailable")),state));},
                        }
                    }
                    // Changes are invalidations, so a burst needs only one query.
                    // Bound wire traffic and avoid replaying a backlog of stale hints.
                    tokio::time::sleep_until(state.next_change).await;
                    let mut resync = false;
                    for _ in 0..512 {
                        match state.receiver.try_recv() {
                            Ok(change) => resync |= change.resource == "*",
                            Err(broadcast::error::TryRecvError::Lagged(_)) => resync = true,
                            Err(_) => break,
                        }
                    }
                    if !state.events.online.load(Ordering::Acquire) {
                        state.done = true;
                        return Some((Ok(frame("unavailable")),state));
                    }
                    state.next_change = tokio::time::Instant::now() + Duration::from_secs(1);
                    return Some((Ok(frame(if resync {"resync_required"} else {"changed"})),state));
                }
            }
        }
    });
    HttpResponse::Ok()
        .insert_header(("Content-Type", "text/event-stream"))
        .insert_header(("Cache-Control", "no-cache, no-store, no-transform"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(stream)
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    for (path, _) in ROUTES {
        cfg.route(path, web::get().to(observe));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i32, role: i32) -> UserBaseI {
        UserBaseI {
            id,
            role,
            username: format!("user-{id}"),
            email: None,
            limit_login: false,
            enable_2fa: false,
        }
    }

    #[test]
    fn resources_owners_and_executions_are_filtered_before_delivery() {
        let scope = Scope {
            resource: "tasks",
            key: Some("task-a".into()),
            execution: Some("execution-a".into()),
        };
        let mut change = Change {
            resource: "tasks".into(),
            key: "task-a".into(),
            owner: Some(2),
            execution: Some("execution-a".into()),
        };
        assert!(!scope.matches(&change, &user(1, 2)));
        assert!(scope.matches(&change, &user(2, 2)));
        assert!(scope.matches(&change, &user(1, 1)));
        change.execution = Some("execution-b".into());
        assert!(!scope.matches(&change, &user(1, 1)));
        change.execution = None;
        assert!(
            scope.matches(&change, &user(1, 1)),
            "task-level changes invalidate any selected execution"
        );
        change.resource = "exports".into();
        assert!(!scope.matches(&change, &user(1, 1)));
        let inbox = Scope {
            resource: "inbox",
            key: None,
            execution: None,
        };
        change.resource = "inbox".into();
        assert!(
            !inbox.matches(&change, &user(1, 1)),
            "administrators still observe only their own inbox"
        );
    }

    #[test]
    fn monitor_streams_match_only_the_requested_rule_or_run_and_visible_owner() {
        for resource in ["monitor_rules", "monitor_runs"] {
            let scope = Scope {
                resource,
                key: Some("selected".into()),
                execution: None,
            };
            let mut change = Change {
                resource: resource.into(),
                key: "selected".into(),
                owner: Some(2),
                execution: None,
            };
            assert!(scope.matches(&change, &user(2, 2)));
            assert!(!scope.matches(&change, &user(3, 2)));
            assert!(scope.matches(&change, &user(3, 1)));
            change.key = "other-resource".into();
            assert!(!scope.matches(&change, &user(2, 1)));
        }
    }

    #[actix_web::test]
    #[ignore = "requires disposable REALTIME_TEST_DATABASE_URL"]
    async fn postgres_commit_rollback_resource_visibility_and_http_stream() {
        use actix_web::{App, body::MessageBody, cookie::Cookie, test};
        use deadpool_postgres::Manager;
        let mut config: tokio_postgres::Config = std::env::var("REALTIME_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("realtime_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema} -c timezone=UTC"));
        let pool = Pool::builder(Manager::new(config.clone(), tokio_postgres::NoTls))
            .max_size(4)
            .build()
            .unwrap();
        let mut client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../source/database/init.sql"))
            .await
            .unwrap();
        for migration in [
            include_str!("../source/database/migrate_data_import.sql"),
            include_str!("../source/database/migrate_data_export.sql"),
            include_str!("../source/database/migrate_federation.sql"),
            include_str!("../source/database/migrate_target_monitor.sql"),
            include_str!("../source/database/migrate_resource_events.sql"),
            include_str!("../source/database/migrate_resource_events.sql"),
        ] {
            client.batch_execute(migration).await.unwrap();
        }
        let owner: i32 = client.query_one("INSERT INTO users(username,password,role) VALUES('observer','unused',2) RETURNING id", &[]).await.unwrap().get(0);
        let other: i32 = client
            .query_one(
                "INSERT INTO users(username,password,role) VALUES('other','unused',2) RETURNING id",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        let events = ResourceEvents::new();
        let listener = tokio::spawn(listen_connection(config, events.clone()));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !events.online.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut receiver = events.sender.subscribe();
        let export_id = Uuid::new_v4();
        let tx = client.transaction().await.unwrap();
        tx.execute("INSERT INTO data_export_task(id,created_by,scope_type,scope_id,query,filter,scope,fields) VALUES($1,$2,'user',$2,'','{}','all','[]')", &[&export_id,&owner]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receiver.recv())
                .await
                .is_err()
        );
        client.execute("INSERT INTO data_export_task(id,created_by,scope_type,scope_id,query,filter,scope,fields) VALUES($1,$2,'user',$2,'','{}','all','[]')", &[&export_id,&owner]).await.unwrap();
        let change = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(change.resource, "exports");
        assert_eq!(change.key, export_id.to_string());
        assert_eq!(change.owner, Some(owner));
        let scope = Scope {
            resource: "exports",
            key: None,
            execution: None,
        };
        assert!(scope.matches(&change, &user(owner, 2)));
        assert!(!scope.matches(&change, &user(other, 2)));

        let task_id = Uuid::new_v4().to_string();
        let task: i32 = client.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target) VALUES($1,$2,'fixture',ARRAY['192.0.2.1'::INET]) RETURNING id", &[&owner,&task_id]).await.unwrap().get(0);
        let execution = Uuid::new_v4().to_string();
        client
            .execute(
                "INSERT INTO scan_task_execution(task_id,execution_id) VALUES($1,$2)",
                &[&task, &execution],
            )
            .await
            .unwrap();
        let scope = Scope {
            resource: "tasks",
            key: Some(task_id.clone()),
            execution: Some(execution),
        };
        assert!(scope.permitted(&pool, &user(owner, 2), None).await.unwrap());
        assert!(!scope.permitted(&pool, &user(other, 2), None).await.unwrap());

        let token = Uuid::new_v4().to_string();
        client.execute("INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)", &[&owner,&token]).await.unwrap();
        let web_events = web::Data::new(events.clone());
        let web_pool = web::Data::new(pool.clone());
        let app = test::init_service(
            App::new()
                .app_data(web_events)
                .app_data(web_pool)
                .wrap(crate::middlewares::smiddleware::AuthMiddleware)
                .configure(configure)
                .configure(crate::target_monitor::configure),
        )
        .await;
        let unauthorized = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-export/tasks/events")
                .to_request(),
        )
        .await;
        assert_eq!(unauthorized.status(), 401);
        let forbidden = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-import/tasks/events")
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(forbidden.status(), 403);
        let foreign_token = Uuid::new_v4().to_string();
        client.execute("INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$2,TRUE)", &[&other,&foreign_token]).await.unwrap();
        let forbidden = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/task/{task_id}/events"))
                .cookie(Cookie::new("session", foreign_token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(forbidden.status(), 403);
        // Collection route must resolve as an event stream, not as a UUID detail.
        let response = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/data-export/tasks/events")
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/event-stream"
        );
        let mut body = Box::pin(response.into_body());
        let ready = futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready, frame("ready"));
        client
            .execute(
                "UPDATE data_export_task SET exported_rows=7 WHERE id=$1",
                &[&export_id],
            )
            .await
            .unwrap();
        let changed = tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(changed, frame("changed"));
        // Monitoring uses rule/run resources, not a global topic subscription.
        let rule_id = Uuid::new_v4();
        let foreign_rule = Uuid::new_v4();
        client.execute("INSERT INTO target_monitor_rule(id,name,created_by,recipient_ids,targets) VALUES($1,'own rule',$2,ARRAY[$3::INTEGER],ARRAY['192.0.2.1']),($4,'other rule',$3,'{}'::INTEGER[],ARRAY['192.0.2.2'])", &[&rule_id,&owner,&other,&foreign_rule]).await.unwrap();
        let run_id = Uuid::new_v4();
        client
            .execute(
                "INSERT INTO target_monitor_run(id,rule_id,status) VALUES($1,$2,'running')",
                &[&run_id, &rule_id],
            )
            .await
            .unwrap();
        for (resource, key) in [("monitor_rules", rule_id), ("monitor_runs", run_id)] {
            let scope = Scope {
                resource,
                key: Some(key.to_string()),
                execution: None,
            };
            assert!(scope.permitted(&pool, &user(owner, 2), None).await.unwrap());
            assert!(
                !scope.permitted(&pool, &user(other, 2), None).await.unwrap(),
                "notification recipients cannot read the rule"
            );
            assert!(scope.permitted(&pool, &user(other, 1), None).await.unwrap());
        }
        for path in [
            format!("/api/target-monitor/rules/{foreign_rule}/runs/events"),
            format!("/api/target-monitor/runs/{run_id}/changes/events"),
        ] {
            // The second path belongs to owner, so authenticate the other user.
            let cookie = if path.contains(&foreign_rule.to_string()) {
                token.clone()
            } else {
                foreign_token.clone()
            };
            let denied = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&path)
                    .cookie(Cookie::new("session", cookie))
                    .to_request(),
            )
            .await;
            assert_eq!(denied.status(), 403);
        }
        let mut monitoring = Vec::new();
        for path in [
            "/api/target-monitor/rules/events".to_string(),
            "/api/target-monitor/changes/events".to_string(),
            format!("/api/target-monitor/rules/{rule_id}/runs/events"),
            format!("/api/target-monitor/runs/{run_id}/changes/events"),
        ] {
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&path)
                    .cookie(Cookie::new("session", token.clone()))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 200, "{path}");
            let mut stream = Box::pin(response.into_body());
            assert_eq!(
                futures_util::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
                    .await
                    .unwrap()
                    .unwrap(),
                frame("ready")
            );
            monitoring.push(stream);
        }
        // A different owner's rule must never reach this user's collection.
        client
            .execute(
                "UPDATE target_monitor_rule SET enabled=FALSE WHERE id=$1",
                &[&foreign_rule],
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                futures_util::future::poll_fn(|cx| monitoring[0].as_mut().poll_next(cx))
            )
            .await
            .is_err()
        );
        let mut notifications = events.sender.subscribe();
        // Drain earlier commits before asserting that a rolled-back run is silent.
        let barrier = Uuid::new_v4().to_string();
        let payload = serde_json::json!({"resource":"test_barrier","key":barrier,"owner":null,"execution":null}).to_string();
        client
            .query_one("SELECT pg_notify('nm_resource_events',$1)", &[&payload])
            .await
            .unwrap();
        loop {
            let change = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            if change.resource == "test_barrier" && change.key == barrier {
                break;
            }
        }
        let tx = client.transaction().await.unwrap();
        tx.execute(
            "UPDATE target_monitor_run SET status='succeeded' WHERE id=$1",
            &[&run_id],
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), notifications.recv())
                .await
                .is_err()
        );
        let tx = client.transaction().await.unwrap();
        tx.execute("INSERT INTO target_monitor_change(id,run_id,rule_id,kind,severity,target) VALUES($1,$2,$3,'port_opened','warning','192.0.2.1')",&[&Uuid::new_v4(),&run_id,&rule_id]).await.unwrap();
        tx.execute("UPDATE target_monitor_run SET status='succeeded',change_count=1,finished_at=NOW() WHERE id=$1",&[&run_id]).await.unwrap();
        tx.commit().await.unwrap();
        let mut notified_resources = std::collections::HashSet::new();
        for _ in 0..2 {
            let notification = tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(notification.owner, Some(owner));
            notified_resources.insert(notification.resource);
        }
        assert_eq!(
            notified_resources,
            std::collections::HashSet::from([
                "monitor_rules".to_string(),
                "monitor_runs".to_string()
            ])
        );
        for stream in &mut monitoring {
            let changed = tokio::time::timeout(
                Duration::from_secs(2),
                futures_util::future::poll_fn(|cx| stream.as_mut().poll_next(cx)),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(changed, frame("changed"));
        }
        let detail: serde_json::Value = test::call_and_read_body_json(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/target-monitor/runs/{run_id}/changes"))
                .cookie(Cookie::new("session", token.clone()))
                .to_request(),
        )
        .await;
        assert_eq!(detail["data"]["run"]["status"], "succeeded");
        assert_eq!(detail["data"]["items"].as_array().unwrap().len(), 1);
        client
            .execute(
                "UPDATE target_monitor_rule SET deleted_at=NOW() WHERE id=$1",
                &[&rule_id],
            )
            .await
            .unwrap();
        let run_scope = Scope {
            resource: "monitor_runs",
            key: Some(run_id.to_string()),
            execution: None,
        };
        assert!(
            !run_scope
                .permitted(&pool, &user(owner, 2), None)
                .await
                .unwrap()
        );
        drop(monitoring);
        client
            .execute(
                "UPDATE session SET is_enable=FALSE WHERE token=$1",
                &[&token],
            )
            .await
            .unwrap();
        let expired = tokio::time::timeout(
            Duration::from_secs(20),
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(expired, frame("unauthorized"));
        assert!(
            futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx))
                .await
                .is_none()
        );
        drop(body);
        assert!(events.connections.lock().unwrap().is_empty());
        drop(app);
        listener.abort();
        let _ = listener.await;
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
    #[test]
    fn only_registered_resources_inherit_read_permissions() {
        assert_eq!(query_path("/api/reports/events"), Some("/api/reports"));
        assert_eq!(
            query_path("/api/inbox/events"),
            Some("/api/inbox/unread-count")
        );
        assert_eq!(query_path("/api/task/not-an-id/events"), None);
        assert_eq!(query_path("/api/config/events"), None);
        let id = Uuid::new_v4();
        for path in [
            "/api/target-monitor/rules".to_string(),
            "/api/target-monitor/changes".to_string(),
            format!("/api/target-monitor/rules/{id}/runs"),
            format!("/api/target-monitor/runs/{id}/changes"),
        ] {
            assert_eq!(query_path(&format!("{path}/events")), Some(path.as_str()));
        }
        assert_eq!(
            query_path("/api/target-monitor/rules/not-a-uuid/runs/events"),
            None
        );
    }
    #[test]
    fn connection_leases_are_bounded_and_released() {
        let events = ResourceEvents::new();
        let leases: Vec<_> = (0..8).map(|_| events.lease(1).unwrap()).collect();
        assert!(events.lease(1).is_none());
        drop(leases);
        assert!(events.connections.lock().unwrap().is_empty());
        assert!(events.lease(1).is_some());
    }
}
