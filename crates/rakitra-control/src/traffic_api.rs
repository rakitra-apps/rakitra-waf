// SPDX-License-Identifier: AGPL-3.0-only
//! Requests while they happen, and links with which others can watch.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rakitra_client::{
    CreatedShare, Done, Failure, LiveChange, LiveSettings, LiveTraffic, NewShare, Plan,
    ShareRenewal, ShareToken, SharedTraffic, Shares,
};

use crate::Status;
use crate::access::Caller;
use crate::api::{Answer, Problem, describe_plan};
use crate::identify::cookie;
use crate::store::describe_agent;

type Shared = State<Arc<Status>>;

/// Browsers keep a cookie for 400 days at most.
const COOKIE_SECONDS: u32 = 400 * 24 * 60 * 60;

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct TrafficQuery {
    /// Only this application.
    #[param(required = false)]
    app: Option<String>,
    /// Only requests after this one: `next` of the last answer.
    #[param(required = false)]
    after: Option<i64>,
}

/// The last requests, at most 50. Empty while live traffic is off.
#[utoipa::path(get, path = "/api/v1/traffic", params(TrafficQuery), responses((status = 200, body = LiveTraffic), (status = "4XX", body = Failure)))]
pub(crate) async fn traffic(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Query(query): Query<TrafficQuery>,
) -> Answer<LiveTraffic> {
    let apps = caller.chosen_apps(query.app.as_ref()).map_err(Problem)?;
    let chosen = |app: &str| apps.is_empty() || apps.iter().any(|one| one == app);
    Ok(Json(status.manager.traffic(query.after, chosen)))
}

/// Whether live traffic is on, and whether it can be shared.
#[utoipa::path(get, path = "/api/v1/traffic/settings", responses((status = 200, body = LiveSettings), (status = "4XX", body = Failure)))]
pub(crate) async fn settings(State(status): Shared) -> Json<LiveSettings> {
    Json(status.manager.live_settings().await)
}

#[utoipa::path(post, path = "/api/v1/traffic/settings", request_body = LiveChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_settings(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<LiveChange>,
) -> Answer<Plan> {
    let change = status.manager.set_live(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    status
        .audited_with(&caller, "live.change", "", change, describe_plan)
        .await
}

/// Links with which someone without an account can watch.
#[utoipa::path(get, path = "/api/v1/shares", responses((status = 200, body = Shares), (status = "4XX", body = Failure)))]
pub(crate) async fn shares(State(status): Shared) -> Answer<Shares> {
    status.accounts.shares().await.map(Json).map_err(Problem)
}

/// Makes a link. It needs a code from the authenticator app, and works on one device.
#[utoipa::path(post, path = "/api/v1/shares", request_body = NewShare, responses((status = 200, body = CreatedShare), (status = "4XX", body = Failure)))]
pub(crate) async fn add_share(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<NewShare>,
) -> Answer<CreatedShare> {
    let apps = match &request.apps[..] {
        [] => "all applications".into(),
        some => some.join(", "),
    };
    let change = status.accounts.add_share(&caller, &request);
    let describe = |done: &CreatedShare| {
        let addresses = format!("{:?}", done.share.addresses).to_lowercase();
        let (id, hours) = (&done.share.id, done.share.hours);
        format!("link {id}, {hours} hours, IP addresses {addresses}")
    };
    status
        .audited_with(&caller, "share.create", &apps, change, describe)
        .await
}

/// Lets the next device that opens the link use it, instead of the present one.
#[utoipa::path(post, path = "/api/v1/shares/{id}/release", params(("id" = String, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn release_share(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> Answer<Done> {
    let change = status.accounts.release_share(&id);
    status.audited(&caller, "share.release", &id, change).await
}

#[utoipa::path(post, path = "/api/v1/shares/{id}/revoke", params(("id" = String, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn revoke_share(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> Answer<Done> {
    let change = status.accounts.revoke_share(&id);
    status.audited(&caller, "share.revoke", &id, change).await
}

/// What a browser with a link knows about it.
async fn device(
    status: &Status,
    headers: &HeaderMap,
    token: &str,
) -> Result<Option<String>, Problem> {
    let id = status.accounts.share_id(token).await.map_err(Problem)?;
    Ok(cookie(headers, &cookie_name(&id)).map(str::to_owned))
}

fn cookie_name(id: &str) -> String {
    format!("rakitra_waf_share_{id}")
}

/// Uses a link on this device. No other device can use it afterwards.
#[utoipa::path(post, path = "/api/v1/share/claim", request_body = ShareToken, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn claim(
    State(status): Shared,
    Extension(mut caller): Extension<Caller>,
    headers: HeaderMap,
    Json(request): Json<ShareToken>,
) -> Result<Response, Problem> {
    let id = status.accounts.share_id(&request.token).await;
    let id = id.map_err(Problem)?;
    let agent = headers.get(header::USER_AGENT);
    let (browser, system) = describe_agent(agent.map_or(&[], |agent| agent.as_bytes()));
    let name = format!("{browser}, {system}");
    let claimed = status
        .accounts
        .claim_share(&request.token, &name, &caller.address);
    let claimed = claimed.await;
    caller.name = "shared link".into();
    let (result, detail) = match &claimed {
        Ok(_) => ("ok", name),
        Err(error) => ("refused", error.to_string()),
    };
    status
        .record(&caller, "share.open", &id, result, &detail)
        .await;
    let secret = claimed.map_err(Problem)?;
    // Browsers would not store a `Secure` cookie of the loopback address, which has no TLS.
    let secure = if caller.tls { "; Secure" } else { "" };
    let name = cookie_name(&id);
    let cookie = format!(
        "{name}={secret}; Path=/api/v1/share; HttpOnly; SameSite=Strict; Max-Age={COOKIE_SECONDS}{secure}"
    );
    let done = Done {
        message: "This device can now use the link.".into(),
    };
    Ok(([(header::SET_COOKIE, cookie)], Json(done)).into_response())
}

/// What someone with a link gets to see.
#[utoipa::path(post, path = "/api/v1/share/traffic", request_body = ShareToken, responses((status = 200, body = SharedTraffic), (status = "4XX", body = Failure)))]
pub(crate) async fn watch(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Json(request): Json<ShareToken>,
) -> Answer<SharedTraffic> {
    let device = device(&status, &headers, &request.token).await?;
    let (accounts, token) = (&status.accounts, &request.token);
    let watched = accounts.watch_share(token, device.as_deref(), request.after, &caller.address);
    watched.await.map(Json).map_err(Problem)
}

/// Lets an expired link work again for the same time. Needs a code of the admin who made it.
#[utoipa::path(post, path = "/api/v1/share/renew", request_body = ShareRenewal, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn renew(
    State(status): Shared,
    Extension(mut caller): Extension<Caller>,
    headers: HeaderMap,
    Json(request): Json<ShareRenewal>,
) -> Answer<Done> {
    let id = status.accounts.share_id(&request.token).await;
    let id = id.map_err(Problem)?;
    let device = device(&status, &headers, &request.token).await?;
    let accounts = &status.accounts;
    let renewed = accounts.renew_share(&request.token, device.as_deref(), &request.code);
    match renewed.await {
        Ok((id, creator)) => {
            caller.name = creator;
            status.record(&caller, "share.renew", &id, "ok", "").await;
            Ok(Json(Done {
                message: "The link works again.".into(),
            }))
        }
        Err(problem) => {
            if let Some(creator) = problem.creator {
                caller.name = creator;
                status
                    .record(&caller, "share.renew", &id, "refused", "code")
                    .await;
            }
            Err(Problem(problem.refusal))
        }
    }
}
