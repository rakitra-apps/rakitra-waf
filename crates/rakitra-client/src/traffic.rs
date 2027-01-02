// SPDX-License-Identifier: AGPL-3.0-only
//! Requests while they happen, and links with which others can watch.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LiveSettings {
    /// Off until an admin turns it on.
    pub enabled: bool,
    /// Whether links work with which someone without an account can watch.
    pub sharing: bool,
    /// Links that can exist at the same time, 1 to 50.
    pub max_links: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LiveChange {
    pub settings: LiveSettings,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

/// The last requests, the oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LiveTraffic {
    /// When it is off, there are no requests.
    pub enabled: bool,
    /// Send it as `after` to only get what is new.
    pub next: i64,
    /// All requests of these applications since this was turned on. Under heavy traffic, only
    /// some of them are in `requests`.
    pub total: u64,
    /// Those of `total` that were let through although something was found.
    pub flagged: u64,
    /// Those of `total` that were refused.
    pub blocked: u64,
    pub requests: Vec<LiveRequest>,
}

/// A request that is over. Only kept in memory, and only for a short time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LiveRequest {
    /// Increases with each request.
    pub number: i64,
    pub time: i64,
    pub app: String,
    #[schema(example = "GET")]
    pub method: String,
    /// Without the query. What looks like a secret is masked.
    pub path: String,
    /// Absent when the visitor left before the answer.
    pub status: Option<u16>,
    /// Without an end for WebSocket.
    pub milliseconds: Option<u32>,
    /// Shortened or absent for some links.
    pub client: Option<String>,
    /// Two letters.
    pub country: Option<String>,
    pub browser: String,
    /// Operating system.
    pub system: String,
    /// `passed`, `flagged` or `blocked`.
    pub action: String,
    /// Whether an attack was recognized. Otherwise it was, for example, a rate limit.
    pub attack: bool,
    /// Kind of what was found, as in the statistics.
    pub category: Option<String>,
    pub rules: Vec<LiveRule>,
    pub score: u32,
    pub threshold: u32,
    /// The event with everything that is known. Absent in links.
    pub event: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LiveRule {
    pub id: String,
    pub name: Option<String>,
}

/// How visitors are shown to someone with a link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ShareAddresses {
    /// Not at all.
    Hidden,
    /// Only the network, such as `203.0.113.x`.
    #[default]
    Masked,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NewShare {
    /// All applications when empty.
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub addresses: ShareAddresses,
    /// 1 to 168, which is 7 days.
    pub hours: u32,
    /// From the authenticator app of the admin who makes the link.
    pub code: String,
    /// Whose code it is. Only needed on the server itself, where nobody is signed in.
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Share {
    pub id: String,
    /// The admin whose code renews it.
    pub creator: String,
    pub apps: Vec<String>,
    pub addresses: ShareAddresses,
    pub hours: u32,
    pub created: i64,
    pub expires: i64,
    /// `active`, `expired`, or `stopped` when its creator is not an active admin anymore.
    pub state: String,
    /// The only device that can use it. Absent until someone opens it.
    pub device: Option<ShareDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ShareDevice {
    /// For example `Firefox, Linux`.
    pub name: String,
    pub address: String,
    pub seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Shares {
    pub settings: LiveSettings,
    /// Where others can open the panel. Without one, links only work on this server.
    pub urls: Vec<String>,
    pub shares: Vec<Share>,
}

/// The link is only shown once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreatedShare {
    /// The end of the address, with the secret: `/live#rws_...`
    pub path: String,
    pub urls: Vec<String>,
    pub share: Share,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareToken {
    pub token: String,
    /// Only requests after this one.
    #[serde(default)]
    pub after: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ShareRenewal {
    pub token: String,
    /// From the authenticator app of the admin who made the link.
    pub code: String,
}

/// What someone with a link gets to see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SharedTraffic {
    /// `new` when no device uses it yet, `other` when another device does, `expired`, or
    /// `active`.
    pub state: String,
    pub expires: Option<i64>,
    /// How long it works after it was renewed.
    pub hours: Option<u32>,
    /// Only when it is active.
    pub traffic: Option<LiveTraffic>,
}
