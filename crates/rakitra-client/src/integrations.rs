// SPDX-License-Identifier: AGPL-3.0-only
//! Types for metrics, notifications, syslog and the panel for other computers. Secrets are only sent to the server, except for a
//! new token, which is shown once.

use rakitra_rules::{SyslogFormat, SyslogProtocol};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{AcmeConsent, Plan};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Integrations {
    /// Absent while they are switched off.
    pub metrics: Option<Metrics>,
    pub notifications: Notifications,
    /// Absent while it is switched off.
    pub syslog: Option<Syslog>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Metrics {
    #[schema(example = "127.0.0.1:9100")]
    pub listen: String,
    /// Whether a token is needed.
    pub token: bool,
    pub listening: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MetricsChange {
    pub enabled: bool,
    pub listen: String,
    /// `keep`, `new` or `none`.
    pub token: String,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

/// The panel, for other computers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemoteAccess {
    pub listen: String,
    /// What people open in the browser.
    pub urls: Vec<String>,
    /// Who may connect. Everyone when it is empty.
    pub allow: Vec<String>,
    /// Whether the certificate comes from Let's Encrypt.
    pub acme: bool,
    /// Browsers warn about a certificate that the server made itself.
    pub own_certificate: bool,
    pub days_left: Option<i32>,
    /// SHA-256.
    pub fingerprint: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RemoteChange {
    pub enabled: bool,
    /// IP and port. When it is empty, the address where the proxy accepts HTTPS, or
    /// `0.0.0.0:9443` when there is none or a name is an IP.
    pub listen: String,
    /// Domains or IPs that people use to open the panel.
    pub names: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    /// Get a certificate from Let's Encrypt.
    #[serde(default)]
    pub acme: bool,
    /// Needed once per server for `acme`.
    #[serde(default)]
    pub consent: Option<AcmeConsent>,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MetricsPlan {
    pub plan: Plan,
    /// A new token. It cannot be read again.
    pub token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Notifications {
    pub telegram: Option<Telegram>,
    pub discord: Option<Channel>,
    pub webhook: Option<Channel>,
    /// Many more blocked requests than usual.
    pub block_spikes: bool,
    pub upstreams: bool,
    pub certificates: bool,
    pub every_block: bool,
    pub pause_minutes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Telegram {
    pub chat_id: String,
    pub status: ChannelStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Channel {
    /// The address without its path, which is a secret. Absent when it cannot be read.
    #[schema(example = "https://discord.com")]
    pub server: Option<String>,
    pub status: ChannelStatus,
}

/// Since the start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ChannelStatus {
    pub last_sent: Option<i64>,
    /// Why the last message was not sent.
    pub error: Option<String>,
}

impl Notifications {
    /// The change that changes nothing.
    pub fn unchanged(&self) -> NotificationsChange {
        NotificationsChange {
            telegram: self.telegram.as_ref().map(|telegram| TelegramChange {
                chat_id: telegram.chat_id.clone(),
                token: None,
            }),
            discord: self.discord.as_ref().map(|_| ChannelChange::default()),
            webhook: self.webhook.as_ref().map(|_| ChannelChange::default()),
            block_spikes: self.block_spikes,
            upstreams: self.upstreams,
            certificates: self.certificates,
            every_block: self.every_block,
            pause_minutes: self.pause_minutes,
            dry_run: true,
            accept_loosening: false,
        }
    }
}

/// Channels that are absent are removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NotificationsChange {
    #[serde(default)]
    pub telegram: Option<TelegramChange>,
    #[serde(default)]
    pub discord: Option<ChannelChange>,
    #[serde(default)]
    pub webhook: Option<ChannelChange>,
    pub block_spikes: bool,
    pub upstreams: bool,
    pub certificates: bool,
    pub every_block: bool,
    pub pause_minutes: u32,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TelegramChange {
    pub chat_id: String,
    /// The present one stays when it is absent.
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ChannelChange {
    /// The present one stays when it is absent.
    #[serde(default)]
    pub url: Option<String>,
}

/// Never shows the secret.
impl std::fmt::Debug for TelegramChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TelegramChange({})", self.chat_id)
    }
}

/// Never shows the secret.
impl std::fmt::Debug for ChannelChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelChange")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Syslog {
    /// `host:port`
    #[schema(example = "siem.example.com:6514")]
    pub address: String,
    pub protocol: SyslogProtocol,
    pub format: SyslogFormat,
    /// File on the server with the authority to trust.
    pub ca: Option<String>,
    pub status: SyslogStatus,
}

/// Since the start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SyslogStatus {
    pub connected: bool,
    pub error: Option<String>,
    pub waiting: usize,
    pub sent: u64,
    /// Messages that did not fit in the queue.
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SyslogChange {
    pub enabled: bool,
    pub address: String,
    #[serde(default)]
    pub protocol: SyslogProtocol,
    #[serde(default)]
    pub format: SyslogFormat,
    #[serde(default)]
    pub ca: Option<String>,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IntegrationTest {
    /// `telegram`, `discord`, `webhook` or `syslog`.
    pub target: String,
}

/// Something that people should know about. Kept in memory only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Alert {
    pub time: i64,
    /// `spike`, `upstream`, `recovered`, `certificate`, `block` or `test`.
    pub kind: String,
    pub app: Option<String>,
    pub text: String,
}
