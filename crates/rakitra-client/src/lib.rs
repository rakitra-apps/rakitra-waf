// SPDX-License-Identifier: AGPL-3.0-only
//! Client for the management API, and the types both sides exchange.

mod accounts;
mod advisor;
mod backup;
mod chat;
mod connect;
mod data;
mod dns;
mod incidents;
mod integrations;
mod servers;
mod statistics;
pub mod text;
mod traffic;
mod types;
mod update;

use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::Method;
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use accounts::*;
pub use advisor::*;
pub use backup::*;
pub use chat::*;
pub use connect::{Credential, Remote, Target, Url};
pub use data::*;
pub use dns::*;
pub use incidents::*;
pub use integrations::*;
pub use servers::{Known, Servers};
pub use statistics::*;
pub use traffic::*;
pub use types::*;
pub use update::*;

/// Longer than a replay may take, see `rakitra-control`.
const TIMEOUT: Duration = Duration::from_secs(90);
/// For work that grows with the size of the database.
const SLOW: Duration = Duration::from_secs(15 * 60);
/// Who uses the CLI or TUI. Only used on the Unix socket, next to the user id that the system
/// reports.
pub const USER_HEADER: &str = "x-rakitra-waf-user";
/// `cli` or `tui`.
pub const INTERFACE_HEADER: &str = "x-rakitra-waf-interface";
const MAX_RESPONSE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Health {
    /// `ok` while the service is running.
    #[schema(example = "ok")]
    pub status: String,
    pub version: String,
    pub uptime_seconds: u64,
    /// Number of applications that the caller may see. 0 without signing in.
    pub apps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Software {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct App {
    pub name: String,
    pub domains: Vec<String>,
    /// `block`, `detect` or `off`.
    pub mode: String,
    pub upstreams: Vec<Upstream>,
    /// Average of the last seconds.
    pub requests_per_second: f64,
    /// In the last 24 hours.
    pub blocked: u64,
    /// When protection comes back, while it is off for a limited time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<i64>,
    /// Absent when the application does not use TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Upstream {
    pub address: String,
    pub backup: bool,
    pub healthy: bool,
    /// Requests in progress.
    pub active: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Certificate {
    /// Whether it is issued and renewed automatically.
    pub acme: bool,
    /// Absent while there is no certificate yet.
    pub days_left: Option<i32>,
    /// SHA-256 of the certificate.
    pub fingerprint: Option<String>,
    /// Why the last attempt to get a certificate failed.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Reloaded {
    pub apps: usize,
    /// Problems that did not prevent the new configuration from being used.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Failure {
    pub error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server understood the request and explains why it was refused.
    #[error("{0}")]
    Refused(String),
    /// Nobody is logged in, or not anymore. Also when a password or code is wrong.
    #[error("{0}")]
    Unauthenticated(String),
    /// TLS works, but nothing shows that this is the right server.
    #[error(
        "the certificate of {server} is not trusted: {reason}. Its fingerprint is {fingerprint}"
    )]
    Untrusted {
        server: String,
        reason: String,
        /// SHA-256, in hexadecimal.
        fingerprint: String,
    },
    #[error("cannot connect to {server} over TLS: {reason}")]
    Tls { server: String, reason: String },
    #[error("cannot connect to {server}: {reason}. Check that the rakitra-waf service is running")]
    Connect {
        server: String,
        // Named `source`, it would be repeated by those who print the causes of an error.
        reason: std::io::Error,
    },
    #[error("the server did not answer within {} seconds", TIMEOUT.as_secs())]
    Timeout,
    #[error("cannot write the result: {0}")]
    Write(std::io::Error),
    #[error("the server answered HTTP {0}")]
    Status(u16),
    #[error("the server's answer cannot be read: {0}")]
    Response(String),
}

/// Connects through the local Unix socket, or to another computer.
#[derive(Debug, Clone, Copy)]
pub struct Client<'a> {
    target: &'a Target,
    interface: &'static str,
}

impl<'a> Client<'a> {
    /// `interface` is `cli` or `tui`, for the audit log.
    pub fn new(target: &'a Target, interface: &'static str) -> Self {
        Self { target, interface }
    }

    pub async fn health(&self) -> Result<Health, ClientError> {
        self.get("/api/v1/health").await
    }

    pub async fn apps(&self) -> Result<Vec<App>, ClientError> {
        self.get("/api/v1/apps").await
    }

    pub async fn app(&self, name: &str) -> Result<AppDetail, ClientError> {
        self.get(&format!("/api/v1/apps/{}", segment(name))).await
    }

    pub async fn add_app(&self, change: &AppChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/apps", change).await
    }

    pub async fn set_app(&self, name: &str, change: &AppChange) -> Result<Plan, ClientError> {
        self.post(&format!("/api/v1/apps/{}", segment(name)), change)
            .await
    }

    /// Who is locked out of an application after failed logins.
    pub async fn locks(&self, app: &str) -> Result<Vec<Lock>, ClientError> {
        self.get(&format!("/api/v1/apps/{}/locks", segment(app)))
            .await
    }

    pub async fn unlock(&self, app: &str, id: &str) -> Result<Done, ClientError> {
        let (app, id) = (segment(app), segment(id));
        self.post(&format!("/api/v1/apps/{app}/locks/{id}/unlock"), &())
            .await
    }

    /// Threat feeds and virtual patches.
    pub async fn feeds(&self) -> Result<Feeds, ClientError> {
        self.get("/api/v1/feeds").await
    }

    pub async fn check_patches(&self) -> Result<Feeds, ClientError> {
        self.post_slow("/api/v1/feeds/patches/check", &()).await
    }

    pub async fn set_patch(&self, id: &str, mode: Option<String>) -> Result<Feeds, ClientError> {
        let path = format!("/api/v1/feeds/patches/{}", segment(id));
        self.post(&path, &PatchChoice { mode }).await
    }

    pub async fn cluster(&self) -> Result<ClusterStatus, ClientError> {
        self.get("/api/v1/cluster").await
    }

    pub async fn rule_sets(&self) -> Result<Vec<RuleSetInfo>, ClientError> {
        self.get("/api/v1/rule-sets").await
    }

    /// The OpenAPI document learned from the traffic of an application.
    pub async fn learned_schema(&self, app: &str) -> Result<serde_json::Value, ClientError> {
        self.get(&format!("/api/v1/apps/{}/schema", segment(app)))
            .await
    }

    /// The OpenAPI document that the requests of an application are compared with.
    pub async fn approved_schema(&self, app: &str) -> Result<serde_json::Value, ClientError> {
        self.get(&format!("/api/v1/apps/{}/schema/approved", segment(app)))
            .await
    }

    pub async fn save_schema(
        &self,
        app: &str,
        document: &serde_json::Value,
    ) -> Result<SchemaFile, ClientError> {
        self.post(
            &format!("/api/v1/apps/{}/schema/approve", segment(app)),
            document,
        )
        .await
    }

    /// What can be chosen for a new application.
    pub async fn app_options(&self) -> Result<AppOptions, ClientError> {
        self.get("/api/v1/app-options").await
    }

    /// The block page as visitors would see it, in HTML.
    pub async fn preview_block_page(
        &self,
        preview: &BlockPagePreview,
    ) -> Result<String, ClientError> {
        let json = serde_json::to_vec(preview)
            .map_err(|error| ClientError::Response(error.to_string()))?;
        // The server takes a form, so that the panel can show the answer in a frame.
        let mut body = b"preview=".to_vec();
        for byte in json {
            body.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
        let page = self.fetch(Method::POST, BLOCK_PAGE_PREVIEW, body).await?;
        String::from_utf8(page.to_vec()).map_err(unreadable)
    }

    pub async fn test_upstream(
        &self,
        request: &UpstreamTest,
    ) -> Result<UpstreamAnswer, ClientError> {
        self.post("/api/v1/upstream-test", request).await
    }

    pub async fn check_app(&self, name: &str) -> Result<AppCheck, ClientError> {
        self.post(&format!("/api/v1/apps/{}/check", segment(name)), &())
            .await
    }

    pub async fn remove_app(&self, name: &str, removal: &AppRemoval) -> Result<Plan, ClientError> {
        self.post(&format!("/api/v1/apps/{}/remove", segment(name)), removal)
            .await
    }

    pub async fn set_mode(&self, name: &str, change: &ModeChange) -> Result<Plan, ClientError> {
        self.post(&format!("/api/v1/apps/{}/mode", segment(name)), change)
            .await
    }

    pub async fn rules(&self) -> Result<Vec<RuleSummary>, ClientError> {
        self.get("/api/v1/rules").await
    }

    pub async fn rule(&self, id: &str) -> Result<RuleDetail, ClientError> {
        self.get(&format!("/api/v1/rules/{}", segment(id))).await
    }

    pub async fn add_rule(&self, change: &RuleChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/rules", change).await
    }

    pub async fn set_rule(&self, id: &str, change: &RuleChange) -> Result<Plan, ClientError> {
        self.post(&format!("/api/v1/rules/{}", segment(id)), change)
            .await
    }

    pub async fn remove_rule(&self, id: &str, removal: &AppRemoval) -> Result<Plan, ClientError> {
        self.post(&format!("/api/v1/rules/{}/remove", segment(id)), removal)
            .await
    }

    pub async fn try_rule(&self, request: &RuleTrialRequest) -> Result<RuleTrial, ClientError> {
        self.post("/api/v1/rule-test", request).await
    }

    pub async fn access(&self) -> Result<AccessOverview, ClientError> {
        self.get("/api/v1/access").await
    }

    pub async fn add_access(&self, change: &AccessChange) -> Result<AccessPlan, ClientError> {
        self.post("/api/v1/access", change).await
    }

    pub async fn remove_access(&self, removal: &AccessRemoval) -> Result<AccessPlan, ClientError> {
        self.post("/api/v1/access/remove", removal).await
    }

    /// Uses the content of a GeoIP database for `country` or `asn`.
    pub async fn install_database(&self, kind: &str, bytes: Vec<u8>) -> Result<Done, ClientError> {
        let path = format!("/api/v1/geoip/{}", segment(kind));
        self.send(Method::POST, &path, bytes).await
    }

    /// In the text format of Prometheus.
    pub async fn metrics(&self) -> Result<String, ClientError> {
        let text = self.fetch(Method::GET, "/api/v1/metrics", Vec::new());
        Ok(String::from_utf8_lossy(&text.await?).into_owned())
    }

    pub async fn alerts(&self) -> Result<Vec<Alert>, ClientError> {
        self.get("/api/v1/alerts").await
    }

    pub async fn integrations(&self) -> Result<Integrations, ClientError> {
        self.get("/api/v1/integrations").await
    }

    pub async fn remote_access(&self) -> Result<Option<RemoteAccess>, ClientError> {
        self.get("/api/v1/remote-access").await
    }

    pub async fn set_remote_access(&self, change: &RemoteChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/remote-access", change).await
    }

    pub async fn vpn_access(&self) -> Result<VpnAccess, ClientError> {
        self.get("/api/v1/remote-access/vpn").await
    }

    pub async fn set_vpn_access(&self, change: &VpnChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/remote-access/vpn", change).await
    }

    pub async fn dns(&self) -> Result<DnsOverview, ClientError> {
        self.get("/api/v1/dns").await
    }

    pub async fn set_dns(&self, change: &DnsSettingsChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/dns", change).await
    }

    pub async fn dns_addresses(&self) -> Result<DnsAddresses, ClientError> {
        self.get("/api/v1/dns/addresses").await
    }

    pub async fn test_dns(&self, test: &DnsTest) -> Result<Done, ClientError> {
        self.post("/api/v1/dns/test", test).await
    }

    /// Where domains lead. Changes nothing.
    pub async fn check_dns(&self, request: &DnsLinkRequest) -> Result<DnsLinks, ClientError> {
        self.post("/api/v1/dns/check", request).await
    }

    pub async fn dns_networks(&self) -> Result<DnsNetworks, ClientError> {
        self.get("/api/v1/dns/networks").await
    }

    pub async fn trust_dns(&self, change: &DnsNetworksChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/dns/networks", change).await
    }

    pub async fn link_dns(&self, request: &DnsLinkRequest) -> Result<DnsLinks, ClientError> {
        self.post("/api/v1/dns/link", request).await
    }

    pub async fn unlink_dns(&self, request: &DnsUnlinkRequest) -> Result<DnsPlan, ClientError> {
        self.post("/api/v1/dns/unlink", request).await
    }

    pub async fn dns_zones(&self) -> Result<DnsZones, ClientError> {
        self.get("/api/v1/dns/zones").await
    }

    pub async fn dns_zone(&self, zone: &str) -> Result<DnsZoneDetail, ClientError> {
        let path = format!("/api/v1/dns/zones/{}", segment(zone));
        self.get(&path).await
    }

    pub async fn change_zone(
        &self,
        zone: &str,
        change: &DnsZoneChange,
    ) -> Result<DnsPlan, ClientError> {
        let path = format!("/api/v1/dns/zones/{}", segment(zone));
        self.post(&path, change).await
    }

    pub async fn dns_records(
        &self,
        zone: &str,
        query: &DnsQuery,
    ) -> Result<DnsRecords, ClientError> {
        let path = format!("/api/v1/dns/zones/{}/search", segment(zone));
        self.post(&path, query).await
    }

    pub async fn change_dns(&self, zone: &str, change: &DnsChange) -> Result<DnsPlan, ClientError> {
        let path = format!("/api/v1/dns/zones/{}/records", segment(zone));
        self.post(&path, change).await
    }

    pub async fn import_dns(&self, zone: &str, import: &DnsImport) -> Result<DnsPlan, ClientError> {
        let path = format!("/api/v1/dns/zones/{}/import", segment(zone));
        self.post(&path, import).await
    }

    /// A zone file in the format of BIND.
    pub async fn export_dns(&self, zone: &str) -> Result<String, ClientError> {
        let path = format!("/api/v1/dns/zones/{}/export", segment(zone));
        let bytes = self.fetch(Method::GET, &path, Vec::new()).await?;
        String::from_utf8(bytes.to_vec()).map_err(unreadable)
    }

    /// A link with which someone without an account can watch the live traffic. The panel does
    /// everything else about it.
    pub async fn add_share(&self, new: &NewShare) -> Result<CreatedShare, ClientError> {
        self.post("/api/v1/shares", new).await
    }

    pub async fn set_metrics(&self, change: &MetricsChange) -> Result<MetricsPlan, ClientError> {
        self.post("/api/v1/integrations/metrics", change).await
    }

    pub async fn set_notifications(
        &self,
        change: &NotificationsChange,
    ) -> Result<Plan, ClientError> {
        self.post("/api/v1/integrations/notifications", change)
            .await
    }

    pub async fn set_syslog(&self, change: &SyslogChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/integrations/syslog", change).await
    }

    /// Sends a message to `telegram`, `discord`, `webhook` or `syslog`.
    pub async fn test_integration(&self, target: &str) -> Result<Done, ClientError> {
        let request = IntegrationTest {
            target: target.into(),
        };
        self.post("/api/v1/integrations/test", &request).await
    }

    pub async fn data(&self) -> Result<DataOverview, ClientError> {
        self.get("/api/v1/data").await
    }

    pub async fn set_data(&self, change: &DataChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/data", change).await
    }

    /// Passes all events that match to `take`, one JSON object per line, the oldest first.
    /// `limit` and `after` do not apply.
    pub async fn export_events(
        &self,
        query: &EventQuery,
        take: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<u64, ClientError> {
        let text = [
            ("app", &query.app),
            ("rule", &query.rule),
            ("category", &query.category),
            ("client", &query.client),
            ("country", &query.country),
            ("action", &query.action),
            ("incident", &query.incident),
        ];
        let text = text.map(|(name, value)| (name, value.clone()));
        let hours = (
            "since_hours",
            query.since_hours.map(|hours| hours.to_string()),
        );
        let path = with_query("/api/v1/events/export", text.into_iter().chain([hours]));
        self.download(&path, take).await
    }

    /// Like [`Client::export_events`], for the audit log, the newest first.
    pub async fn export_audit(
        &self,
        query: &AuditQuery,
        take: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<u64, ClientError> {
        let parts = [
            ("actor", query.actor.clone()),
            ("action", query.action.clone()),
            (
                "since_hours",
                query.since_hours.map(|hours| hours.to_string()),
            ),
        ];
        let path = with_query("/api/v1/audit/export", parts.into_iter());
        self.download(&path, take).await
    }

    /// Returns the number of lines. A download that stops halfway is an error.
    async fn download(
        &self,
        path: &str,
        mut take: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<u64, ClientError> {
        let opened = self.open(Method::GET, path, Vec::new());
        let (response, _connection) = tokio::time::timeout(TIMEOUT, opened)
            .await
            .map_err(|_| ClientError::Timeout)??;
        let status = response.status();
        let mut body = response.into_body();
        if !status.is_success() {
            let body = Limited::new(body, MAX_RESPONSE)
                .collect()
                .await
                .map_err(unreadable)?;
            return Err(refused(status, &body.to_bytes()));
        }
        let mut lines = 0;
        // Each part has to come in time, however long all of it takes.
        while let Some(frame) = tokio::time::timeout(TIMEOUT, body.frame())
            .await
            .map_err(|_| ClientError::Timeout)?
        {
            let frame = frame.map_err(|_| {
                ClientError::Response("the export was cut off before it finished".into())
            })?;
            if let Ok(data) = frame.into_data() {
                lines += data.iter().filter(|byte| **byte == b'\n').count() as u64;
                take(&data).map_err(ClientError::Write)?;
            }
        }
        Ok(lines)
    }

    pub async fn backups(&self) -> Result<Backups, ClientError> {
        self.get("/api/v1/backups").await
    }

    pub async fn create_backup(&self) -> Result<BackupFile, ClientError> {
        self.post_slow("/api/v1/backups", &()).await
    }

    pub async fn set_backup(&self, change: &BackupSettingsChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/backups/settings", change).await
    }

    /// Passes the encrypted file to `take`.
    pub async fn download_backup(
        &self,
        name: &str,
        take: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<(), ClientError> {
        let path = format!("/api/v1/backups/{}/download", segment(name));
        self.download(&path, take).await.map(drop)
    }

    pub async fn remove_backup(&self, name: &str) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/backups/{}/remove", segment(name)), &())
            .await
    }

    /// Prepares a restore, which the next start of the service applies.
    pub async fn restore_backup(
        &self,
        name: &str,
        passphrase: &str,
    ) -> Result<PendingRestore, ClientError> {
        let request = RestoreRequest {
            passphrase: passphrase.into(),
        };
        self.post_slow(
            &format!("/api/v1/backups/{}/restore", segment(name)),
            &request,
        )
        .await
    }

    pub async fn cancel_restore(&self) -> Result<Done, ClientError> {
        self.post("/api/v1/backups/cancel-restore", &()).await
    }

    pub async fn updates(&self) -> Result<Updates, ClientError> {
        self.get("/api/v1/updates").await
    }

    pub async fn check_update(&self) -> Result<Updates, ClientError> {
        self.post("/api/v1/updates/check", &()).await
    }

    pub async fn download_update(&self) -> Result<UpdateInfo, ClientError> {
        self.post_slow("/api/v1/updates/download", &()).await
    }

    /// Sends a package from this computer.
    pub async fn upload_update(&self, package: Vec<u8>) -> Result<UpdateInfo, ClientError> {
        let answer = tokio::time::timeout(
            SLOW,
            self.request(Method::POST, "/api/v1/updates/upload", package),
        )
        .await
        .map_err(|_| ClientError::Timeout)??;
        serde_json::from_slice(&answer).map_err(unreadable)
    }

    pub async fn cancel_update(&self) -> Result<Done, ClientError> {
        self.post("/api/v1/updates/cancel", &()).await
    }

    /// Makes the server read its configuration file again.
    pub async fn reload(&self) -> Result<Reloaded, ClientError> {
        self.post("/api/v1/config/reload", &()).await
    }

    pub async fn events(&self, query: &EventQuery) -> Result<Vec<Event>, ClientError> {
        self.post("/api/v1/events/search", query).await
    }

    /// Attack chains, the most serious first.
    pub async fn incidents(&self, query: &IncidentQuery) -> Result<Vec<Incident>, ClientError> {
        self.post("/api/v1/incidents/search", query).await
    }

    pub async fn incident(&self, id: &str) -> Result<IncidentDetail, ClientError> {
        self.get(&format!("/api/v1/incidents/{}", segment(id)))
            .await
    }

    /// Passes a report to `take`, in English and with times for the time zone of this person.
    /// `format` is `pdf`, `html`, or `md`.
    pub async fn incident_report(
        &self,
        id: &str,
        format: &str,
        take: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<(), ClientError> {
        let path = format!("/api/v1/incidents/{}/report", segment(id));
        let query = [
            ("format", Some(format.to_owned())),
            ("time_zone", Some(text::zone_name())),
        ];
        let path = with_query(&path, query.into_iter());
        self.download(&path, take).await.map(|_| ())
    }

    /// Conversations of this person with the AI chat, the newest first.
    pub async fn chats(&self) -> Result<Vec<ChatSummary>, ClientError> {
        self.get("/api/v1/advisor/chats").await
    }

    pub async fn chat(&self, id: &str) -> Result<Chat, ClientError> {
        self.get(&format!("/api/v1/advisor/chats/{}", segment(id)))
            .await
    }

    /// Sends a message, in a new conversation when `id` is absent. The answer comes later, see
    /// [`Self::chat`].
    pub async fn say(&self, id: Option<&str>, text: &str) -> Result<Chat, ClientError> {
        let request = ChatRequest { text: text.into() };
        let path = match id {
            Some(id) => format!("/api/v1/advisor/chats/{}", segment(id)),
            None => "/api/v1/advisor/chats".into(),
        };
        self.post(&path, &request).await
    }

    /// What would be sent of a message. Sends nothing.
    pub async fn preview_chat(
        &self,
        request: &ChatPreviewRequest,
    ) -> Result<ChatPreview, ClientError> {
        self.post("/api/v1/advisor/chat-preview", request).await
    }

    pub async fn stop_chat(&self, id: &str) -> Result<Chat, ClientError> {
        let path = format!("/api/v1/advisor/chats/{}/stop", segment(id));
        self.post(&path, &()).await
    }

    pub async fn delete_chat(&self, id: &str) -> Result<Done, ClientError> {
        let path = format!("/api/v1/advisor/chats/{}/delete", segment(id));
        self.post(&path, &()).await
    }

    pub async fn statistics(&self, query: &StatisticsQuery) -> Result<Statistics, ClientError> {
        let mut path = "/api/v1/statistics?".to_owned();
        if let Some(app) = &query.app {
            path += &format!("app={}&", segment(app));
        }
        let hours = query.hours.map(i64::from);
        for (name, value) in [
            ("hours", hours),
            ("since", query.since),
            ("until", query.until),
        ] {
            if let Some(value) = value {
                path += &format!("{name}={value}&");
            }
        }
        self.get(&path).await
    }

    /// Follows what happens each second, until the server ends the stream or `see` returns
    /// `false`. The first list has the last minute.
    pub async fn live(
        &self,
        app: Option<&str>,
        mut see: impl FnMut(&[Pulse]) -> bool,
    ) -> Result<(), ClientError> {
        let mut path = "/api/v1/statistics/live".to_owned();
        if let Some(app) = app {
            path += &format!("?app={}", segment(app));
        }
        let opened = self.open(Method::GET, &path, Vec::new());
        let (response, _connection) = tokio::time::timeout(TIMEOUT, opened)
            .await
            .map_err(|_| ClientError::Timeout)??;
        let status = response.status();
        let mut body = Limited::new(response.into_body(), MAX_RESPONSE);
        if !status.is_success() {
            let body = body.collect().await.map_err(unreadable)?.to_bytes();
            return Err(refused(status, &body));
        }
        let mut text = Vec::new();
        while let Some(frame) = tokio::time::timeout(TIMEOUT, body.frame())
            .await
            .map_err(|_| ClientError::Timeout)?
        {
            if let Ok(data) = frame.map_err(unreadable)?.into_data() {
                text.extend_from_slice(&data);
            }
            while let Some(end) = text.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = text.drain(..=end).collect();
                if let Some(data) = line.strip_prefix(b"data:")
                    && !see(&serde_json::from_slice::<Vec<Pulse>>(data).map_err(unreadable)?)
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub async fn event(&self, id: &str) -> Result<EventDetail, ClientError> {
        self.get(&format!("/api/v1/events/{}", segment(id))).await
    }

    /// Records whether the group an event belongs to is an attack or a mistake.
    pub async fn judge(&self, id: &str, judgement: &Judgement) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/events/{}/judge", segment(id)), judgement)
            .await
    }

    /// What the AI Advisor would get to see. Nothing is sent to anyone.
    pub async fn advisor_facts(&self, request: &FactsRequest) -> Result<Facts, ClientError> {
        self.post("/api/v1/advisor/facts", request).await
    }

    pub async fn advisor(&self) -> Result<AdvisorState, ClientError> {
        self.get("/api/v1/advisor").await
    }

    pub async fn set_advisor(&self, change: &AdvisorChange) -> Result<Plan, ClientError> {
        self.post("/api/v1/advisor", change).await
    }

    /// Sends a fixed sentence to the provider, with these settings.
    pub async fn test_advisor(&self, change: &AdvisorChange) -> Result<Done, ClientError> {
        self.post("/api/v1/advisor/test", change).await
    }

    /// Starts a question. [`Self::advice`] tells how far it is.
    pub async fn ask_advisor(&self, request: &AskRequest) -> Result<Advice, ClientError> {
        self.post("/api/v1/advisor/ask", request).await
    }

    pub async fn advice(&self, id: &str) -> Result<Advice, ClientError> {
        self.get(&format!("/api/v1/advisor/answers/{}", segment(id)))
            .await
    }

    /// The last answer about an event that this person may see.
    pub async fn advice_about(&self, event: &str) -> Result<Option<Advice>, ClientError> {
        self.get(&format!("/api/v1/advisor/events/{}", segment(event)))
            .await
    }

    /// The last answer to "What should I do first?" for someone with the rights of this person.
    pub async fn advice_next(&self) -> Result<Option<Advice>, ClientError> {
        self.get("/api/v1/advisor/next").await
    }

    /// The last answer about a rule that only records, or about an application where none blocks.
    pub async fn advice_ready(
        &self,
        rule: Option<&str>,
        app: Option<&str>,
    ) -> Result<Option<Advice>, ClientError> {
        let (name, value) = match (rule, app) {
            (Some(rule), _) => ("rule", rule),
            (None, app) => ("app", app.unwrap_or_default()),
        };
        self.get(&format!("/api/v1/advisor/ready?{name}={}", segment(value)))
            .await
    }

    pub async fn stop_advice(&self, id: &str) -> Result<Advice, ClientError> {
        let path = format!("/api/v1/advisor/answers/{}/stop", segment(id));
        self.post(&path, &()).await
    }

    pub async fn rate_advice(&self, id: &str, helped: bool) -> Result<Done, ClientError> {
        let path = format!("/api/v1/advisor/answers/{}/feedback", segment(id));
        self.post(&path, &AdviceFeedback { helped }).await
    }

    pub async fn false_positives(&self) -> Result<Vec<FalsePositive>, ClientError> {
        self.get("/api/v1/false-positives").await
    }

    pub async fn exceptions(&self) -> Result<Vec<Exception>, ClientError> {
        self.get("/api/v1/exceptions").await
    }

    pub async fn add_exception(&self, new: &NewException) -> Result<ExceptionPlan, ClientError> {
        self.post("/api/v1/exceptions", new).await
    }

    pub async fn extend_exception(&self, id: i64, to: &Extension) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/exceptions/{id}/extend"), to)
            .await
    }

    pub async fn revoke_exception(&self, id: i64) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/exceptions/{id}/revoke"), &())
            .await
    }

    pub async fn replay(&self, request: &ReplayRequest) -> Result<Replay, ClientError> {
        self.post("/api/v1/replay", request).await
    }

    /// How far the replay is that was started with this id.
    pub async fn replay_progress(&self, id: &str) -> Result<ReplayProgress, ClientError> {
        self.get(&format!("/api/v1/replay/{}", segment(id))).await
    }

    pub async fn versions(&self) -> Result<Vec<Version>, ClientError> {
        self.get("/api/v1/config/versions").await
    }

    pub async fn version(&self, id: i64) -> Result<VersionDetail, ClientError> {
        self.get(&format!("/api/v1/config/versions/{id}")).await
    }

    pub async fn apply(&self, change: &Change) -> Result<Plan, ClientError> {
        self.post("/api/v1/config/apply", change).await
    }

    pub async fn rollback(&self, change: &Rollback) -> Result<Plan, ClientError> {
        self.post("/api/v1/config/rollback", change).await
    }

    pub async fn readiness(&self) -> Result<Vec<Readiness>, ClientError> {
        self.get("/api/v1/readiness").await
    }

    pub async fn doctor(&self) -> Result<Vec<Finding>, ClientError> {
        self.get("/api/v1/doctor").await
    }

    pub async fn setup(&self) -> Result<Setup, ClientError> {
        self.get("/api/v1/auth/setup").await
    }

    pub async fn open_invitation(&self, token: &str) -> Result<Invitation, ClientError> {
        let token = InvitationToken {
            token: token.into(),
        };
        self.post("/api/v1/auth/invitation", &token).await
    }

    pub async fn enroll(&self, new: &Enrollment) -> Result<Authenticator, ClientError> {
        self.post("/api/v1/auth/enroll", new).await
    }

    pub async fn confirm(&self, code: &Confirmation) -> Result<Enrolled, ClientError> {
        self.post("/api/v1/auth/confirm", code).await
    }

    pub async fn users(&self) -> Result<Vec<User>, ClientError> {
        self.get("/api/v1/users").await
    }

    pub async fn invite(&self, new: &NewInvitation) -> Result<Invited, ClientError> {
        self.post("/api/v1/users/invite", new).await
    }

    pub async fn set_role(&self, id: i64, role: &RoleChange) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/users/{id}/role"), role).await
    }

    pub async fn set_disabled(&self, id: i64, disabled: bool) -> Result<Done, ClientError> {
        let action = if disabled { "disable" } else { "enable" };
        self.post(&format!("/api/v1/users/{id}/{action}"), &())
            .await
    }

    pub async fn reset_user(&self, id: i64) -> Result<Invited, ClientError> {
        self.post(&format!("/api/v1/users/{id}/reset"), &()).await
    }

    pub async fn tokens(&self) -> Result<Vec<ApiToken>, ClientError> {
        self.get("/api/v1/tokens").await
    }

    pub async fn add_token(&self, new: &NewToken) -> Result<CreatedToken, ClientError> {
        self.post("/api/v1/tokens", new).await
    }

    pub async fn revoke_token(&self, id: i64) -> Result<Done, ClientError> {
        self.post(&format!("/api/v1/tokens/{id}/revoke"), &()).await
    }

    pub async fn audit(&self, query: &AuditQuery) -> Result<Vec<AuditEntry>, ClientError> {
        self.post("/api/v1/audit/search", query).await
    }

    /// First step of logging in from another computer.
    pub async fn login(&self, login: &Login) -> Result<Ticket, ClientError> {
        self.post("/api/v1/auth/login", login).await
    }

    /// Second step. Returns the secret of the session.
    pub async fn verify(&self, verification: &Verification) -> Result<String, ClientError> {
        let body = serde_json::to_vec(verification).map_err(unreadable)?;
        let path = "/api/v1/auth/verify";
        let answer = async {
            let (response, _connection) = self.open(Method::POST, path, body).await?;
            let status = response.status();
            let cookie = response.headers().get(http::header::SET_COOKIE).cloned();
            let body = Limited::new(response.into_body(), MAX_RESPONSE);
            let body = body.collect().await.map_err(unreadable)?.to_bytes();
            if !status.is_success() {
                return Err(refused(status, &body));
            }
            cookie
                .as_ref()
                .and_then(|cookie| cookie.to_str().ok()?.strip_prefix(connect::COOKIE))
                .and_then(|cookie| cookie.split(';').next())
                .map(Into::into)
                .ok_or_else(|| ClientError::Response("there is no session".into()))
        };
        tokio::time::timeout(TIMEOUT, answer)
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    /// Who the server thinks this is.
    pub async fn me(&self) -> Result<Identity, ClientError> {
        self.get("/api/v1/auth/me").await
    }

    pub async fn logout(&self) -> Result<Done, ClientError> {
        self.post("/api/v1/auth/logout", &()).await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.send(Method::GET, path, Vec::new()).await
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body =
            serde_json::to_vec(body).map_err(|error| ClientError::Response(error.to_string()))?;
        self.send(Method::POST, path, body).await
    }

    async fn post_slow<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, ClientError> {
        let body =
            serde_json::to_vec(body).map_err(|error| ClientError::Response(error.to_string()))?;
        let answer = tokio::time::timeout(SLOW, self.request(Method::POST, path, body))
            .await
            .map_err(|_| ClientError::Timeout)??;
        serde_json::from_slice(&answer).map_err(unreadable)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<T, ClientError> {
        serde_json::from_slice(&self.fetch(method, path, body).await?).map_err(unreadable)
    }

    async fn fetch(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Bytes, ClientError> {
        tokio::time::timeout(TIMEOUT, self.request(method, path, body))
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Bytes, ClientError> {
        let (response, _connection) = self.open(method, path, body).await?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(unreadable)?
            .to_bytes();
        if !status.is_success() {
            return Err(refused(status, &body));
        }
        Ok(body)
    }

    /// Sends a request. The connection has to be kept until the body was read.
    async fn open(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(http::Response<Incoming>, Connection), ClientError> {
        let stream = self.target.connect().await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(unreadable)?;
        let connection = Connection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = self
            .target
            .identify(http::Request::builder())
            .method(method)
            .uri(path)
            .header(INTERFACE_HEADER, self.interface)
            .header(
                http::header::CONTENT_TYPE,
                if path == BLOCK_PAGE_PREVIEW {
                    "application/x-www-form-urlencoded"
                } else {
                    "application/json"
                },
            )
            .body(Full::new(Bytes::from(body)))
            .map_err(unreadable)?;
        let response = sender.send_request(request).await.map_err(unreadable)?;
        Ok((response, connection))
    }
}

const BLOCK_PAGE_PREVIEW: &str = "/api/v1/block-page-preview";

/// Closes when it is not needed anymore.
struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn unreadable(error: impl std::fmt::Display) -> ClientError {
    ClientError::Response(error.to_string())
}

fn refused(status: http::StatusCode, body: &[u8]) -> ClientError {
    match serde_json::from_slice::<Failure>(body) {
        Ok(failure) if status == http::StatusCode::UNAUTHORIZED => {
            ClientError::Unauthenticated(failure.error)
        }
        Ok(failure) => ClientError::Refused(failure.error),
        Err(_) => ClientError::Status(status.as_u16()),
    }
}

/// Name of the person, also when they use sudo.
fn user() -> String {
    let known = ["SUDO_USER", "USER"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|name| !name.is_empty());
    let visible = |c: char| if c.is_ascii_graphic() { c } else { '?' };
    known.unwrap_or_default().chars().map(visible).collect()
}

/// A path with the parts of a query that have a value.
fn with_query(path: &str, parts: impl Iterator<Item = (&'static str, Option<String>)>) -> String {
    let parts: Vec<_> = parts
        .filter_map(|(name, value)| Some(format!("{name}={}", segment(&value?))))
        .collect();
    format!("{path}?{}", parts.join("&"))
}

/// Keeps what a user typed inside one segment of the path.
fn segment(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}
