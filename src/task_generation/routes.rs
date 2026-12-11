use super::{
    Policy,
    service::{self, Result},
};
use crate::{
    admin::UserBaseI, audit::AuditContext, config::AutomaticTargetConfig,
    runtime_config::RuntimeConfig,
};
use actix_web::{HttpRequest, HttpResponse, web};
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

fn respond<T: serde::Serialize>(result: Result<T>) -> HttpResponse {
    match result {
        Ok(data) => HttpResponse::Ok().json(json!({"success":true,"data":data})),
        Err(error) => {
            HttpResponse::build(error.status).json(json!({"success":false,"message":error.message}))
        }
    }
}
async fn list(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    respond(service::list(&pool, &user).await)
}
async fn create(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<service::PolicyInput>,
) -> HttpResponse {
    respond(
        service::save(
            &pool,
            &user,
            None,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
async fn update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<service::PolicyInput>,
) -> HttpResponse {
    respond(
        service::save(
            &pool,
            &user,
            Some(id.into_inner()),
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: i64,
}
async fn archive(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<Revision>,
) -> HttpResponse {
    respond(
        service::archive(
            &pool,
            &user,
            id.into_inner(),
            input.expected_revision,
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
async fn binding(pool: web::Data<Pool>, user: UserBaseI, id: web::Path<Uuid>) -> HttpResponse {
    respond(service::binding(&pool, &user, id.into_inner()).await)
}
async fn bind(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<service::BindingInput>,
) -> HttpResponse {
    respond(
        service::bind(
            &pool,
            &user,
            id.into_inner(),
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
async fn preview(
    req: HttpRequest,
    user: UserBaseI,
    config: web::Data<RuntimeConfig<AutomaticTargetConfig>>,
    data: web::Data<super::GenerationData>,
    input: web::Json<Policy>,
) -> HttpResponse {
    if let Err(e) = service::admin(&user) {
        return respond::<()>(Err(e));
    }
    let started = std::time::Instant::now();
    let result = service::preview(
        input.into_inner(),
        config.get().await.value,
        data.get().await,
    )
    .await;
    tracing::info!(event = "GenerationPreviewCompleted",
        request_id = %crate::logs::write::request_id(&req),
        elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
        success = result.is_ok());
    respond(result)
}
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/task-generation")
            .app_data(
                web::JsonConfig::default()
                    .limit(64 * 1024)
                    .error_handler(|_, _| {
                        actix_web::error::InternalError::from_response("invalid_generation_payload",HttpResponse::BadRequest().json(json!({"success":false,"message":"任务生成请求格式无效或超过 64 KiB"}))).into()
                    }),
            )
            .route("/policies", web::get().to(list))
            .route("/policies", web::post().to(create))
            .route("/policies/{id}", web::put().to(update))
            .route("/policies/{id}", web::delete().to(archive))
            .route("/preview", web::post().to(preview))
            .route("/scanners/{id}", web::get().to(binding))
            .route("/scanners/{id}", web::put().to(bind)),
    );
}
