// SPDX-License-Identifier: AGPL-3.0-only
//! Handlers for metrics, notifications and syslog.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use rakitra_client::{
    Alert, Done, Failure, IntegrationTest, Integrations, MetricsChange, MetricsPlan,
    NotificationsChange, Plan, RemoteAccess, RemoteChange, SyslogChange, VpnAccess, VpnChange,
};

use crate::Status;
use crate::access::Caller;
use crate::api::{Answer, Problem, describe_plan};
use crate::manager::METRICS_TYPE;

type Shared = State<Arc<Status>>;

/// Everything in the text format of Prometheus, for the applications that the caller may see.
#[utoipa::path(get, path = "/api/v1/metrics", responses((status = 200, body = String, content_type = "text/plain")))]
pub(crate) async fn metrics(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
) -> impl IntoResponse {
    let text = status.manager.metrics_text(|app| caller.sees(app));
    ([(header::CONTENT_TYPE, METRICS_TYPE)], text)
}

/// What was noticed lately, the newest first.
#[utoipa::path(get, path = "/api/v1/alerts", responses((status = 200, body = Vec<Alert>)))]
pub(crate) async fn alerts(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
) -> Json<Vec<Alert>> {
    let mut alerts = status.manager.alerts();
    alerts.retain(|alert| alert.app.as_ref().is_none_or(|app| caller.sees(app)));
    Json(alerts)
}

/// Settings and state of metrics, notifications and syslog, without their secrets.
#[utoipa::path(get, path = "/api/v1/integrations", responses((status = 200, body = Integrations)))]
pub(crate) async fn integrations(State(status): Shared) -> Json<Integrations> {
    Json(status.manager.integrations().await)
}

#[utoipa::path(post, path = "/api/v1/integrations/metrics", request_body = MetricsChange, responses((status = 200, body = MetricsPlan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_metrics(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<MetricsChange>,
) -> Answer<MetricsPlan> {
    let change = status.manager.set_metrics(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let describe = |done: &MetricsPlan| describe_plan(&done.plan);
    status
        .audited_with(&caller, "metrics.change", &request.listen, change, describe)
        .await
}

#[utoipa::path(post, path = "/api/v1/integrations/notifications", request_body = NotificationsChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_notifications(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<NotificationsChange>,
) -> Answer<Plan> {
    let change = status.manager.set_notifications(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    status
        .audited_with(&caller, "notifications.change", "", change, describe_plan)
        .await
}

#[utoipa::path(post, path = "/api/v1/integrations/syslog", request_body = SyslogChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_syslog(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<SyslogChange>,
) -> Answer<Plan> {
    let change = status.manager.set_syslog(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let address = &request.address;
    status
        .audited_with(&caller, "syslog.change", address, change, describe_plan)
        .await
}

/// How the panel can be opened from other computers. `null` when it is closed.
#[utoipa::path(get, path = "/api/v1/remote-access", responses((status = 200, body = Option<RemoteAccess>)))]
pub(crate) async fn remote_access(State(status): Shared) -> Json<Option<RemoteAccess>> {
    Json(status.manager.remote_access().await)
}

/// Works after the service restarts.
#[utoipa::path(post, path = "/api/v1/remote-access", request_body = RemoteChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_remote_access(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<RemoteChange>,
) -> Answer<Plan> {
    let change = status.manager.set_remote_access(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let names = request.names.join(", ");
    status
        .audited_with(
            &caller,
            "remote-access.change",
            &names,
            change,
            describe_plan,
        )
        .await
}

/// How the panel can be opened inside of a VPN, without TLS.
#[utoipa::path(get, path = "/api/v1/remote-access/vpn", responses((status = 200, body = VpnAccess)))]
pub(crate) async fn vpn_access(State(status): Shared) -> Json<VpnAccess> {
    Json(status.manager.vpn_access().await)
}

/// Works at once.
#[utoipa::path(post, path = "/api/v1/remote-access/vpn", request_body = VpnChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_vpn_access(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<VpnChange>,
) -> Answer<Plan> {
    let change = status.manager.set_vpn_access(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let address = &request.address;
    status
        .audited_with(&caller, "vpn-access.change", address, change, describe_plan)
        .await
}

/// Sends a message to a channel or the syslog server, with the settings that are in use.
#[utoipa::path(post, path = "/api/v1/integrations/test", request_body = IntegrationTest, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn test_integration(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<IntegrationTest>,
) -> Answer<Done> {
    let test = status.manager.test_integration(&request);
    status
        .audited(&caller, "integrations.test", &request.target, test)
        .await
}
