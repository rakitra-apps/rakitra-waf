// SPDX-License-Identifier: AGPL-3.0-only
//! Types for accounts, tokens and the audit log.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Who is using the API, and what they may do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Identity {
    /// Email address, or a description when it is not a person with an account.
    pub name: String,
    /// `viewer`, `operator` or `admin`. Absent for a token.
    pub role: Option<String>,
    /// For example `events:read`.
    pub scopes: Vec<String>,
    /// The only applications they may use. All when empty.
    #[serde(default)]
    #[schema(required = true)]
    pub apps: Vec<String>,
    /// Recovery codes that were not used yet. Absent when there is no account.
    pub recovery_codes: Option<u32>,
    /// Whether the page with the live traffic can be used.
    #[serde(default)]
    pub live_traffic: bool,
}

/// Whether there is an account yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Setup {
    pub needed: bool,
}

/// Leave email and name empty for the very first account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct NewInvitation {
    pub email: Option<String>,
    pub name: Option<String>,
    pub role: String,
    /// The only applications they may use. All when empty, and always for an admin.
    pub apps: Vec<String>,
}

/// A token to create an account, or to choose a new password and authenticator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Invited {
    /// Only shown once, and works once.
    pub token: String,
    pub expires: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InvitationToken {
    pub token: String,
}

/// What an invitation is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Invitation {
    /// Absent when the first administrator chooses it.
    pub email: Option<String>,
    pub name: Option<String>,
    pub role: String,
    pub expires: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct Enrollment {
    pub token: String,
    pub name: String,
    /// Only used when the invitation has none.
    pub email: String,
    pub password: String,
}

/// What an authenticator app needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Authenticator {
    /// To type in by hand.
    pub secret: String,
    pub uri: String,
    /// The same as a QR code: rows of `0` and `1`, where `1` is dark.
    pub qr: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Confirmation {
    pub token: String,
    /// The first code of the authenticator.
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Enrolled {
    pub email: String,
    /// Only shown once. Each of them replaces the authenticator once.
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Login {
    pub email: String,
    pub password: String,
}

/// The password was right. A code is needed as well.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Ticket {
    pub ticket: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Verification {
    pub ticket: String,
    /// From the authenticator, or a recovery code.
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PasswordChange {
    pub current: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub role: String,
    /// The only applications they may use. All when empty.
    #[serde(default)]
    #[schema(required = true)]
    pub apps: Vec<String>,
    /// `active`, `reset` until a new password is chosen, or `disabled`.
    pub state: String,
    pub created: i64,
    pub last_login: Option<i64>,
    pub recovery_codes: u32,
    pub sessions: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleChange {
    pub role: String,
    /// The only applications they may use, or all when the list is empty. They stay the same when
    /// this is absent.
    #[serde(default)]
    pub apps: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct NewToken {
    pub name: String,
    /// For example `events:read`.
    pub scopes: Vec<String>,
    /// All applications when empty.
    pub apps: Vec<String>,
    pub expires_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub scopes: Vec<String>,
    pub apps: Vec<String>,
    pub creator: String,
    pub created: i64,
    pub expires: i64,
    pub last_used: Option<i64>,
    /// `active`, `expired` or `revoked`.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreatedToken {
    /// Only shown once.
    pub token: String,
    pub details: ApiToken,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AuditQuery {
    pub actor: Option<String>,
    /// The start of the action, such as `user.`.
    pub action: Option<String>,
    pub since_hours: Option<u32>,
    /// Only entries before the one with this number.
    pub before: Option<i64>,
    pub limit: Option<u32>,
}

/// Something that someone did, or tried to do (SC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuditEntry {
    pub number: i64,
    pub time: i64,
    pub actor: String,
    /// `web`, `cli`, `tui`, `api` or `system`.
    pub interface: String,
    /// For example `config.apply`.
    pub action: String,
    pub object: String,
    /// IP address, or `local` for the Unix socket.
    pub address: String,
    /// `ok`, `refused` or `denied`.
    pub result: String,
    /// More about the result, in the language of the user.
    pub detail: String,
}
