// SPDX-License-Identifier: AGPL-3.0-only
//! Logging in, users, tokens and the audit log.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rakitra_client::{
    ApiToken, AuditEntry, AuditQuery, Authenticator, Confirmation, CreatedToken, Done, Enrolled,
    Enrollment, Failure, Identity, Invitation, InvitationToken, Invited, Login, NewInvitation,
    NewToken, PasswordChange, RoleChange, Setup, Ticket, User, Verification,
};

use crate::Status;
use crate::access::{Caller, Who};
use crate::accounts::Failed;
use crate::api::{Answer, Problem};
use crate::identify::COOKIE;
use crate::manager::Refusal;
use crate::store::{AuditFilter, SESSION, now};

type Shared = State<Arc<Status>>;

fn with_cookie(caller: &Caller, value: &str, seconds: i64, body: impl IntoResponse) -> Response {
    // Browsers would not store a `Secure` cookie of the loopback address, which has no TLS.
    let secure = if caller.tls { "; Secure" } else { "" };
    let cookie =
        format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}");
    ([(header::SET_COOKIE, cookie)], body).into_response()
}

/// Whether the first account still has to be created.
#[utoipa::path(get, path = "/api/v1/auth/setup", responses((status = 200, body = Setup), (status = "4XX", body = Failure)))]
pub(crate) async fn setup(State(status): Shared) -> Answer<Setup> {
    status.accounts.setup().await.map(Json).map_err(Problem)
}

/// Shows what an invitation is for.
#[utoipa::path(post, path = "/api/v1/auth/invitation", request_body = InvitationToken, responses((status = 200, body = Invitation), (status = "4XX", body = Failure)))]
pub(crate) async fn open_invitation(
    State(status): Shared,
    Json(request): Json<InvitationToken>,
) -> Answer<Invitation> {
    let opened = status.accounts.open_invitation(&request.token).await;
    opened.map(Json).map_err(Problem)
}

/// Chooses a password. The account exists after the authenticator is confirmed.
#[utoipa::path(post, path = "/api/v1/auth/enroll", request_body = Enrollment, responses((status = 200, body = Authenticator), (status = "4XX", body = Failure)))]
pub(crate) async fn enroll(
    State(status): Shared,
    Json(request): Json<Enrollment>,
) -> Answer<Authenticator> {
    status
        .accounts
        .enroll(&request)
        .await
        .map(Json)
        .map_err(Problem)
}

/// Finishes an account. The web panel is logged in afterwards.
#[utoipa::path(post, path = "/api/v1/auth/confirm", request_body = Confirmation, responses((status = 200, body = Enrolled), (status = "4XX", body = Failure)))]
pub(crate) async fn confirm(
    State(status): Shared,
    Extension(mut caller): Extension<Caller>,
    Json(request): Json<Confirmation>,
) -> Result<Response, Problem> {
    let (id, enrolled) = status.accounts.confirm(&request).await.map_err(Problem)?;
    if caller.who == Who::Nobody {
        caller.name.clone_from(&enrolled.email);
    }
    status
        .record(&caller, "user.enroll", &enrolled.email, "ok", "")
        .await;
    if caller.interface != "web" {
        return Ok(Json(enrolled).into_response());
    }
    let secret = status.accounts.start_session(id).await.map_err(Problem)?;
    Ok(with_cookie(
        &caller,
        &secret,
        SESSION / 1000,
        Json(enrolled),
    ))
}

/// Failed attempts for addresses that do not exist are not recorded, because people also type
/// their password there by mistake.
async fn failed(status: &Status, mut caller: Caller, step: &str, failed: Failed) -> Problem {
    if let Some(email) = failed.known {
        caller.name = email.clone();
        status
            .record(&caller, "login", &email, "refused", step)
            .await;
    }
    Problem(failed.refusal)
}

/// First step: the password.
#[utoipa::path(post, path = "/api/v1/auth/login", request_body = Login, responses((status = 200, body = Ticket), (status = "4XX", body = Failure)))]
pub(crate) async fn login(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<Login>,
) -> Answer<Ticket> {
    match status.accounts.login(&request).await {
        Ok(ticket) => Ok(Json(ticket)),
        Err(error) => Err(failed(&status, caller, "wrong password", error).await),
    }
}

/// Second step: a code from the authenticator, or a recovery code. Sets the session cookie.
#[utoipa::path(post, path = "/api/v1/auth/verify", request_body = Verification, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn verify(
    State(status): Shared,
    Extension(mut caller): Extension<Caller>,
    Json(request): Json<Verification>,
) -> Result<Response, Problem> {
    match status.accounts.verify(&request).await {
        Ok(session) => {
            caller.name.clone_from(&session.email);
            status
                .record(&caller, "login", &session.email, "ok", "")
                .await;
            let done = Done {
                message: format!("Signed in as {}.", session.email),
            };
            Ok(with_cookie(
                &caller,
                &session.secret,
                SESSION / 1000,
                Json(done),
            ))
        }
        Err(error) => Err(failed(&status, caller, "wrong code", error).await),
    }
}

/// Who is logged in. 401 when nobody is.
#[utoipa::path(get, path = "/api/v1/auth/me", responses((status = 200, body = Identity), (status = "4XX", body = Failure)))]
pub(crate) async fn me(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
) -> Answer<Identity> {
    if let Some(problem) = &caller.problem {
        return Err(Problem(problem.clone()));
    }
    if caller.who == Who::Nobody {
        return Err(Problem(Refusal::Unauthenticated("sign in first".into())));
    }
    let live_traffic = status.manager.live_settings().await.enabled;
    Ok(Json(Identity {
        live_traffic,
        ..caller.identity()
    }))
}

/// Ends the session.
#[utoipa::path(post, path = "/api/v1/auth/logout", responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn logout(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
) -> Result<Response, Problem> {
    if let Who::User { session, .. } = &caller.who {
        status
            .accounts
            .end_session(session)
            .await
            .map_err(Problem)?;
        status
            .record(&caller, "logout", &caller.name, "ok", "")
            .await;
    }
    let done = Done {
        message: "You are signed out.".into(),
    };
    Ok(with_cookie(&caller, "", 0, Json(done)))
}

/// Changes one's own password.
#[utoipa::path(post, path = "/api/v1/auth/password", request_body = PasswordChange, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn change_password(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<PasswordChange>,
) -> Answer<Done> {
    let Who::User { id, session, .. } = &caller.who else {
        return Err(Problem(Refusal::Unauthenticated("sign in first".into())));
    };
    let change = status.accounts.change_password(*id, session, &request);
    status
        .audited(&caller, "user.password", &caller.name, change)
        .await
}

#[utoipa::path(get, path = "/api/v1/users", responses((status = 200, body = Vec<User>), (status = "4XX", body = Failure)))]
pub(crate) async fn users(State(status): Shared) -> Answer<Vec<User>> {
    status.accounts.users().await.map(Json).map_err(Problem)
}

/// Creates a token with which someone creates their own account.
#[utoipa::path(post, path = "/api/v1/users/invite", request_body = NewInvitation, responses((status = 200, body = Invited), (status = "4XX", body = Failure)))]
pub(crate) async fn invite(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<NewInvitation>,
) -> Answer<Invited> {
    let object = match &request.email {
        Some(email) if request.apps.is_empty() => format!("{email} ({})", request.role),
        Some(email) => format!("{email} ({} for {})", request.role, request.apps.join(", ")),
        None => "first admin".into(),
    };
    status
        .audited(
            &caller,
            "user.invite",
            &object,
            status.accounts.invite(&request),
        )
        .await
}

/// Name of a user for the audit log.
async fn describe(status: &Status, id: i64) -> String {
    let user = status.accounts.user(id).await;
    user.map_or_else(|_| format!("user {id}"), |user| user.email)
}

#[utoipa::path(post, path = "/api/v1/users/{id}/role", request_body = RoleChange, params(("id" = i64, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn set_role(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<i64>,
    Json(request): Json<RoleChange>,
) -> Answer<Done> {
    let about = match request.apps.as_deref() {
        None => String::new(),
        Some([]) => " for all applications".into(),
        Some(apps) => format!(" for {}", apps.join(", ")),
    };
    let email = describe(&status, id).await;
    let object = format!("{email} becomes {}{about}", request.role);
    let change = status.accounts.set_role(&caller, id, &request);
    status.audited(&caller, "user.role", &object, change).await
}

/// Ends all sessions. The user cannot log in until they are enabled again.
#[utoipa::path(post, path = "/api/v1/users/{id}/disable", params(("id" = i64, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn disable(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<i64>,
) -> Answer<Done> {
    let object = describe(&status, id).await;
    let change = status.accounts.set_disabled(&caller, id, true);
    status
        .audited(&caller, "user.disable", &object, change)
        .await
}

#[utoipa::path(post, path = "/api/v1/users/{id}/enable", params(("id" = i64, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn enable(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<i64>,
) -> Answer<Done> {
    let object = describe(&status, id).await;
    let change = status.accounts.set_disabled(&caller, id, false);
    status
        .audited(&caller, "user.enable", &object, change)
        .await
}

/// Ends all sessions, and lets the user choose a new password and authenticator.
#[utoipa::path(post, path = "/api/v1/users/{id}/reset", params(("id" = i64, Path)), responses((status = 200, body = Invited), (status = "4XX", body = Failure)))]
pub(crate) async fn reset(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<i64>,
) -> Answer<Invited> {
    let object = describe(&status, id).await;
    let change = status.accounts.reset(&caller, id);
    status.audited(&caller, "user.reset", &object, change).await
}

#[utoipa::path(get, path = "/api/v1/tokens", responses((status = 200, body = Vec<ApiToken>), (status = "4XX", body = Failure)))]
pub(crate) async fn tokens(State(status): Shared) -> Answer<Vec<ApiToken>> {
    status.accounts.tokens().await.map(Json).map_err(Problem)
}

/// Creates a token for a program. It is only shown once.
#[utoipa::path(post, path = "/api/v1/tokens", request_body = NewToken, responses((status = 200, body = CreatedToken), (status = "4XX", body = Failure)))]
pub(crate) async fn add_token(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<NewToken>,
) -> Answer<CreatedToken> {
    let mut object = format!("{} ({})", request.name, request.scopes.join(", "));
    if !request.apps.is_empty() {
        object.push_str(&format!(" for {}", request.apps.join(", ")));
    }
    let change = status.accounts.add_token(&caller, &request);
    status
        .audited(&caller, "token.create", &object, change)
        .await
}

#[utoipa::path(post, path = "/api/v1/tokens/{id}/revoke", params(("id" = i64, Path)), responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn revoke_token(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(id): Path<i64>,
) -> Answer<Done> {
    let object = format!("token {id}");
    let change = status.accounts.revoke_token(id);
    status
        .audited(&caller, "token.revoke", &object, change)
        .await
}

/// What was changed, and by whom. The newest entries first.
#[utoipa::path(post, path = "/api/v1/audit/search", request_body = AuditQuery, responses((status = 200, body = Vec<AuditEntry>), (status = "4XX", body = Failure)))]
pub(crate) async fn audit(
    State(status): Shared,
    Json(request): Json<AuditQuery>,
) -> Answer<Vec<AuditEntry>> {
    let given = |text: Option<String>| text.filter(|text| !text.is_empty());
    let filter = AuditFilter {
        actor: given(request.actor),
        action: given(request.action),
        since: request
            .since_hours
            .map_or(0, |hours| now() - i64::from(hours) * 60 * 60 * 1000),
        before: request.before,
        limit: request.limit.unwrap_or(50).clamp(1, 1000),
    };
    let entries = status.manager.audit_entries(&filter).await;
    entries.map(Json).map_err(Problem)
}
