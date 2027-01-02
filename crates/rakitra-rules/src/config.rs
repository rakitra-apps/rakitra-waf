// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use rakitra_engine::Limits;
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

use crate::ConfigError;
use crate::advisor::AdvisorConfig;
use crate::api::{ApiConfig, FeedsConfig, RuleSetConfig};
use crate::block_page::BlockPageConfig;
use crate::bot::{
    AntiReplayConfig, BehaviorConfig, BotAction, ChallengeConfig, DynamicConfig, GateConfig,
    WaitingRoomConfig,
};
use crate::custom::{ConditionConfig, parse_network};
use crate::day::Day;
use crate::dns::DnsConfig;
use crate::integrations::{Integrations, MetricsConfig, NotificationsConfig, SyslogConfig};
use crate::live::LiveTrafficConfig;
use crate::standard::{
    ClusterConfig, ClusterRole, EbpfConfig, KubernetesConfig, PluginConfig, SharedConfig,
};

/// Content of `rakitra-waf.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    pub acme: Option<AcmeConfig>,
    #[serde(default)]
    pub geoip: GeoIpConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    /// Absent when nobody collects them.
    pub metrics: Option<MetricsConfig>,
    #[serde(default)]
    pub notifications: NotificationsConfig,
    pub syslog: Option<SyslogConfig>,
    #[serde(default)]
    pub live_traffic: LiveTrafficConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    #[serde(default)]
    pub advisor: AdvisorConfig,
    #[serde(default)]
    pub apps: Vec<AppConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// OWASP CRS and imported ModSecurity rules.
    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,
    #[serde(default)]
    pub feeds: FeedsConfig,
    /// Absent on a single server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_limits: Option<SharedConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<PluginConfig>,
    #[serde(default)]
    pub ebpf: EbpfConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<KubernetesConfig>,
}

impl Config {
    /// Access from other computers at an address of the proxy. The proxy then recognizes the panel
    /// by its name, as it does with applications, so no other port has to be open.
    pub fn shared_panel(&self) -> Option<&RemoteConfig> {
        let controller =
            (self.cluster.as_ref()).is_some_and(|cluster| cluster.role == ClusterRole::Controller);
        let remote = self.admin.remote.as_ref()?;
        (!controller && self.proxy.listen_tls.contains(&remote.listen)).then_some(remote)
    }

    /// Whether any built-in attack detector looks at the requests of this application, or of
    /// any application when `app` is `None`. Without one, only rules of one's own can match.
    pub fn detects_attacks(&self, app: Option<&str>) -> bool {
        self.rules.iter().any(|rule| {
            let attacks = !matches!(
                rule.detector,
                None | Some(
                    DetectorName::MalformedBody | DetectorName::DataLeak | DetectorName::ErrorLeak
                )
            );
            let chosen = app
                .is_none_or(|app| rule.apps.is_empty() || rule.apps.iter().any(|name| name == app));
            attacks
                && chosen
                && rule.mode != ModeName::Off
                && !rule.expires.is_some_and(Day::is_over)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Addresses for plain HTTP.
    #[serde(default)]
    pub listen: Vec<SocketAddr>,
    /// Addresses for HTTPS.
    #[serde(default)]
    pub listen_tls: Vec<SocketAddr>,
    /// Port visitors use for HTTPS, for redirects. Differs from `listen_tls` behind port mapping.
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    /// Memory for request bodies that are being inspected, for all requests together.
    #[serde(default = "default_body_memory")]
    pub body_memory_mb: u32,
}

fn default_https_port() -> u16 {
    443
}

fn default_body_memory() -> u32 {
    256
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupSchedule {
    #[default]
    Off,
    Daily,
    Weekly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BackupConfig {
    pub schedule: BackupSchedule,
    /// Automatic backups that are kept. Backups that a person made stay.
    pub keep: u32,
    /// File with the passphrase that backups are encrypted with.
    pub passphrase_file: Option<PathBuf>,
    /// Where backups are written. `backups` next to the database when absent.
    pub directory: Option<PathBuf>,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            schedule: BackupSchedule::Off,
            keep: 7,
            passphrase_file: None,
            directory: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpdateConfig {
    /// Folder on a web server with releases. Only looked at when a person asks.
    pub url: Option<String>,
}

/// Databases in MaxMind format, which the administrator supplies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoIpConfig {
    pub country: Option<PathBuf>,
    pub asn: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    /// Used by the CLI and TUI.
    pub socket: PathBuf,
    pub web_ui: bool,
    /// Address of the web panel. Must be a loopback address.
    pub listen: SocketAddr,
    /// Access from other computers. Closed when it is absent (SC-03).
    pub remote: Option<RemoteConfig>,
    /// The web panel without TLS, inside of a VPN. Closed when it is absent.
    pub vpn: Option<VpnConfig>,
}

/// The VPN already encrypts, so the panel does without a certificate there. It listens on this one
/// address, at the port of `admin.listen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    /// Address of this server inside of the VPN.
    pub address: IpAddr,
    /// Who may connect. Never empty.
    pub allow: Vec<IpNet>,
}

impl VpnConfig {
    /// Whether an address may connect.
    pub fn admits(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|network| network.contains(&ip))
    }
}

/// Whether nobody on the internet can have an address of this network: private ones, those that
/// Tailscale and providers use inside, unique local ones, and loopback.
pub fn is_internal(network: &IpNet) -> bool {
    const INTERNAL: [&str; 7] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "fc00::/7",
        "::1/128",
    ];
    let mut known = INTERNAL
        .iter()
        .filter_map(|text| text.parse::<IpNet>().ok());
    known.any(|known| known.contains(network))
}

/// Always with TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// May be one of `proxy.listen_tls`, see [`Config::shared_panel`].
    pub listen: SocketAddr,
    /// Domains and addresses that people use to get here. Other names are refused.
    pub names: Vec<String>,
    /// Get a certificate for the names with the settings under `acme`.
    #[serde(default)]
    pub acme: bool,
    /// Without certificate, key, and `acme`, the server makes its own.
    #[serde(default)]
    pub certificate: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Who may connect. Everyone when it is empty.
    #[serde(default)]
    pub allow: Vec<IpNet>,
    /// A CDN or proxy in front of the panel.
    #[serde(default)]
    pub client_ip: ClientIpConfig,
}

impl RemoteConfig {
    /// Whether an address may connect.
    pub fn admits(&self, ip: IpAddr) -> bool {
        self.allow.is_empty() || self.allow.iter().any(|network| network.contains(&ip))
    }
}

impl AdminConfig {
    /// Where the proxy hands over requests for the panel, next to the management socket.
    pub fn panel_socket(&self) -> PathBuf {
        self.socket.with_extension("panel")
    }
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/rakitra-waf/admin.sock"),
            web_ui: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 9180)),
            remote: None,
            vpn: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingConfig {
    /// Write one line per request.
    pub access: bool,
    /// Names whose values are masked in addition to the built-in ones.
    pub mask: Vec<String>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            access: true,
            mask: Vec::new(),
        }
    }
}

/// Events, recorded requests, exceptions and the history of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    pub path: PathBuf,
    /// Standard mode: a file with the address of a PostgreSQL database
    /// (`postgres://user:password@host/name`). The data then does not go to `path`, but the
    /// folder of `path` is still used for other files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postgres_file: Option<PathBuf>,
    /// The oldest recordings and events are deleted once the database is larger than this.
    pub max_mb: u32,
    pub event_days: u32,
    /// How long the audit log is kept.
    pub audit_days: u32,
    pub recording: RecordingConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: "/var/lib/rakitra-waf/rakitra-waf.db".into(),
            postgres_file: None,
            max_mb: 1024,
            event_days: 30,
            audit_days: 365,
            recording: RecordingConfig::default(),
        }
    }
}

/// Requests that are kept for replay, without their secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RecordingConfig {
    pub enabled: bool,
    /// Share of ordinary requests. Requests that matched a rule are always recorded.
    pub sample_percent: u32,
    pub days: u32,
    /// Requests with a longer body are recorded without it.
    pub body_bytes: usize,
}

impl Default for RecordingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sample_percent: 10,
            days: 7,
            body_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Agreement to the terms of service of the certificate authority.
    #[serde(default)]
    pub accept_terms: bool,
    pub email: Option<String>,
    #[serde(default = "default_directory")]
    pub directory: String,
    /// PEM file with the root certificate of a private ACME server.
    pub ca: Option<PathBuf>,
    #[serde(default = "default_acme_storage")]
    pub storage: PathBuf,
    /// How to prove that a domain is ours.
    #[serde(default, skip_serializing_if = "AcmeChallenge::is_auto")]
    pub challenge: AcmeChallenge,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeChallenge {
    /// With DNS records when a DNS provider has all domains of a certificate, or else over HTTP.
    #[default]
    Auto,
    Http,
    Dns,
}

impl Config {
    /// Whether certificates can be requested with DNS records.
    pub fn proves_with_dns(&self) -> bool {
        let challenge = self.acme.as_ref().map(|acme| acme.challenge);
        challenge.unwrap_or_default() != AcmeChallenge::Http && !self.dns.providers.is_empty()
    }

    /// Whether they can be requested over HTTP.
    pub fn proves_with_http(&self) -> bool {
        let challenge = self.acme.as_ref().map(|acme| acme.challenge);
        challenge.unwrap_or_default() != AcmeChallenge::Dns && !self.proxy.listen.is_empty()
    }
}

impl AppConfig {
    /// A host name that belongs to this application, for requests to it.
    pub fn host(&self) -> Option<String> {
        let plain = self.domains.iter().find(|name| !name.contains('*'));
        plain.cloned().or_else(|| {
            let any = self.domains.first();
            any.map(|name| name.replacen('*', "www", 1))
        })
    }
}

impl AcmeChallenge {
    fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            accept_terms: false,
            email: None,
            directory: default_directory(),
            ca: None,
            storage: default_acme_storage(),
            challenge: AcmeChallenge::Auto,
        }
    }
}

fn default_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".into()
}

fn default_acme_storage() -> PathBuf {
    "/var/lib/rakitra-waf/acme".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub name: String,
    pub domains: Vec<String>,
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub balance: Balance,
    /// Use HTTP/2 to the upstreams: negotiated over TLS, with prior knowledge otherwise.
    #[serde(default)]
    pub upstream_http2: bool,
    #[serde(default)]
    pub upstream_tls: UpstreamTlsConfig,
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub client_ip: ClientIpConfig,
    #[serde(default = "enabled")]
    pub websocket: bool,
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub mode: ModeName,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    #[serde(default)]
    pub on_engine_error: OnEngineError,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub access: AccessConfig,
    #[serde(default)]
    pub endpoints: Vec<EndpointConfig>,
    /// How many requests one visitor may send. All that fit a request apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<RateLimitConfig>,
    /// Locks out whoever fails to log in too often.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_protection: Vec<LoginConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<ChallengeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavior: Option<BehaviorConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_room: Option<WaitingRoomConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_replay: Option<AntiReplayConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<DynamicConfig>,
    /// GraphQL, gRPC, WebSocket and the schema of the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ApiConfig>,
    #[serde(default)]
    pub block_page: BlockPageConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub name: String,
    /// A path, or the start of one when it ends with `*`.
    #[serde(default = "every_path")]
    pub path: String,
    /// All methods when empty.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Who is counted: `ip`, or `header:name`. A request without that header counts by address.
    #[serde(default = "by_address")]
    pub key: String,
    pub requests: u32,
    pub seconds: u32,
    /// `challenge` asks for proof of work instead of refusing, and lets those who pass continue.
    #[serde(default)]
    pub action: BotAction,
    /// `detect` records who would be refused, without refusing anyone.
    #[serde(default)]
    pub mode: ModeName,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    pub name: String,
    /// The address logins are sent to, or the start of it when it ends with `*`.
    pub path: String,
    #[serde(default = "posting")]
    pub methods: Vec<String>,
    /// The statuses the application answers a failed login with.
    #[serde(default = "unauthorized")]
    pub failure_status: Vec<u16>,
    /// A field of a form or JSON body. With it, failures are counted per address and account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_field: Option<String>,
    #[serde(default = "five")]
    pub attempts: u32,
    #[serde(default = "ten_minutes")]
    pub seconds: u32,
    #[serde(default = "quarter_hour")]
    pub lock_seconds: u32,
    /// `detect` records who would be refused, without refusing anyone.
    #[serde(default)]
    pub mode: ModeName,
}

fn posting() -> Vec<String> {
    vec!["POST".into()]
}

fn unauthorized() -> Vec<u16> {
    vec![401, 403]
}

fn five() -> u32 {
    5
}

fn ten_minutes() -> u32 {
    600
}

fn quarter_hour() -> u32 {
    900
}

fn every_path() -> String {
    "/*".into()
}

fn by_address() -> String {
    "ip".into()
}

fn enabled() -> bool {
    true
}

fn default_threshold() -> u32 {
    5
}

/// Limits of one request. What exceeds them is not inspected, so block mode refuses it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    pub url_bytes: usize,
    pub headers: usize,
    pub header_bytes: usize,
    pub parameters: usize,
    pub depth: usize,
    pub body_bytes: usize,
    /// Body without uploaded files.
    pub text_bytes: usize,
    /// Beginning of a response that is inspected, when there are rules for responses.
    pub response_bytes: usize,
    pub inspection_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        let limits = Limits::default();
        Self {
            url_bytes: limits.url_bytes,
            headers: limits.headers,
            header_bytes: limits.header_bytes,
            parameters: limits.parameters,
            depth: limits.depth,
            body_bytes: limits.body_bytes,
            text_bytes: limits.text_bytes,
            response_bytes: 256 * 1024,
            inspection_ms: u64::try_from(limits.time.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// Who may reach the application. `allow` wins over everything else.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AccessConfig {
    /// `deny` refuses everyone who is not in `allow`.
    pub default: AccessDefault,
    #[serde(deserialize_with = "networks")]
    #[schema(value_type = Vec<String>)]
    pub allow: Vec<IpNet>,
    #[serde(deserialize_with = "networks")]
    #[schema(value_type = Vec<String>)]
    pub deny: Vec<IpNet>,
    pub deny_countries: Vec<String>,
    pub only_countries: Vec<String>,
    pub deny_asns: Vec<u32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessDefault {
    #[default]
    Allow,
    Deny,
}

fn networks<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|text| {
            parse_network(text)
                .ok_or_else(|| serde::de::Error::custom(format!("\"{text}\" is not an IP or CIDR")))
        })
        .collect()
}

/// Other modes for part of the application. The first one that fits applies.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    /// A path, or the start of one when it ends with `*`.
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub mode: Option<ModeName>,
    /// Modes of single rules, by id.
    #[serde(default)]
    pub rules: BTreeMap<String, ModeName>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(from = "UpstreamForm")]
pub struct UpstreamConfig {
    pub address: String,
    pub weight: u32,
    /// Only used while no other upstream is available.
    pub backup: bool,
}

/// An upstream is written as just its address, or with settings.
#[derive(Deserialize)]
#[serde(untagged)]
enum UpstreamForm {
    Address(String),
    Full(FullUpstream),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullUpstream {
    address: String,
    #[serde(default = "default_weight")]
    weight: u32,
    #[serde(default)]
    backup: bool,
}

fn default_weight() -> u32 {
    1
}

impl From<UpstreamForm> for UpstreamConfig {
    fn from(form: UpstreamForm) -> Self {
        match form {
            UpstreamForm::Address(address) => Self {
                address,
                weight: 1,
                backup: false,
            },
            UpstreamForm::Full(FullUpstream {
                address,
                weight,
                backup,
            }) => Self {
                address,
                weight,
                backup,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    #[default]
    RoundRobin,
    LeastConnections,
    /// The same client keeps reaching the same upstream.
    IpHash,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamTlsConfig {
    pub verify: bool,
    /// Name in the upstream's certificate, when it differs from its address.
    pub server_name: Option<String>,
    /// PEM file with the authority that signed the upstream's certificate.
    #[schema(value_type = Option<String>)]
    pub ca: Option<PathBuf>,
}

impl Default for UpstreamTlsConfig {
    fn default() -> Self {
        Self {
            verify: true,
            server_name: None,
            ca: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct HealthCheckConfig {
    pub path: String,
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    /// Consecutive failures before an upstream is taken out. One success brings it back.
    pub failures: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            interval_seconds: 10,
            timeout_seconds: 2,
            failures: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub connect_seconds: u64,
    /// Longest silence of the upstream. Does not apply to WebSocket connections.
    pub read_seconds: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_seconds: 5,
            read_seconds: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ClientIpConfig {
    /// Only requests from these addresses may tell who the client is.
    #[schema(value_type = Vec<String>)]
    pub trusted_proxies: Vec<IpNet>,
    pub header: String,
}

impl Default for ClientIpConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            header: "x-forwarded-for".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM file with the certificate, followed by its intermediates.
    #[schema(value_type = Option<String>)]
    pub certificate: Option<PathBuf>,
    #[schema(value_type = Option<String>)]
    pub key: Option<PathBuf>,
    /// Get and renew the certificate automatically, instead of the two files.
    #[serde(default)]
    pub acme: bool,
    #[serde(default)]
    pub min_version: TlsVersion,
    /// Redirect HTTP to HTTPS, once there is a certificate.
    #[serde(default = "enabled")]
    pub redirect: bool,
    #[serde(default)]
    pub hsts: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            certificate: None,
            key: None,
            acme: false,
            min_version: TlsVersion::default(),
            redirect: enabled(),
            hsts: false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
pub enum TlsVersion {
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    #[serde(rename = "1.3")]
    V1_3,
}

/// From the weakest to the strongest.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ModeName {
    Off,
    /// New applications and rules start by recording only.
    #[default]
    Detect,
    Block,
}

impl fmt::Display for ModeName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Off => "off",
            Self::Detect => "detect",
            Self::Block => "block",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnEngineError {
    #[default]
    Reject,
    Pass,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    pub name: String,
    /// A built-in detector. Otherwise the rule has a condition of its own in `when`.
    pub detector: Option<DetectorName>,
    pub when: Option<ConditionConfig>,
    #[serde(default)]
    pub mode: ModeName,
    #[serde(default)]
    pub action: RuleAction,
    #[serde(default = "default_score")]
    pub score: u32,
    /// Applications the rule is for. All of them when empty.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Settings of the detector `upload`.
    pub upload: Option<UploadConfig>,
    /// Why it exists, for example a CVE or ticket.
    pub note: Option<String>,
    /// The last day it has an effect, in UTC.
    #[schema(value_type = Option<String>, format = Date)]
    pub expires: Option<Day>,
}

fn default_score() -> u32 {
    5
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Adds `score`, which blocks once the threshold of the application is reached.
    #[default]
    Score,
    /// Blocks right away.
    Block,
    /// Accepts the request without evaluating the rules after this one.
    Allow,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UploadConfig {
    pub max_bytes: Option<usize>,
    pub allow_extensions: Vec<String>,
    pub deny_extensions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorName {
    CommandInjection,
    Crlf,
    DataLeak,
    ErrorLeak,
    LdapInjection,
    MalformedBody,
    PathTraversal,
    SqlInjection,
    Ssrf,
    Upload,
    Webshell,
    XpathInjection,
    Xss,
    Xxe,
}

impl DetectorName {
    /// What a match means, for administrators (EZ-04). Follows the place that matched.
    pub fn finding(self) -> &'static str {
        match self {
            Self::CommandInjection => "contains a command or code that the server could run",
            Self::Crlf => "contains a line break that could add a header",
            Self::DataLeak => "contains a key or credential",
            Self::ErrorLeak => "contains an internal application error",
            Self::LdapInjection => "changes an LDAP search",
            Self::MalformedBody => "breaks its own format",
            Self::PathTraversal => "points to a file outside the intended folder",
            Self::SqlInjection => "contains a database command",
            Self::Ssrf => "contains an internal network address",
            Self::Upload => "is a file type that is not allowed",
            Self::Webshell => "uploads or opens a webshell",
            Self::XpathInjection => "changes an XPath search",
            Self::Xss => "contains a script that could run in a browser",
            Self::Xxe => "loads an external XML entity",
        }
    }
}

impl RuleConfig {
    /// Every setting with its default, also those of the parts that are usually absent.
    pub(crate) fn example() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            detector: None,
            when: None,
            mode: ModeName::default(),
            action: RuleAction::default(),
            score: default_score(),
            apps: Vec::new(),
            upload: Some(UploadConfig::default()),
            note: None,
            expires: None,
        }
    }
}

impl AppConfig {
    /// Every setting with its default, also those of the parts that are usually absent.
    pub fn example() -> Self {
        Self {
            name: String::new(),
            domains: Vec::new(),
            upstreams: Vec::new(),
            balance: Balance::default(),
            upstream_http2: false,
            upstream_tls: UpstreamTlsConfig::default(),
            health_check: Some(HealthCheckConfig::default()),
            timeouts: Timeouts::default(),
            client_ip: ClientIpConfig::default(),
            websocket: enabled(),
            tls: Some(TlsConfig::default()),
            mode: ModeName::default(),
            threshold: default_threshold(),
            on_engine_error: OnEngineError::default(),
            limits: LimitsConfig::default(),
            access: AccessConfig::default(),
            endpoints: Vec::new(),
            rate_limits: Vec::new(),
            login_protection: Vec::new(),
            challenge: None,
            behavior: None,
            waiting_room: None,
            anti_replay: None,
            gate: None,
            dynamic: None,
            api: None,
            block_page: BlockPageConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&Self::read(path)?)
    }

    /// The text of a configuration file, not checked yet.
    pub fn read(path: &Path) -> Result<String, ConfigError> {
        std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self =
            serde_saphyr::from_str(text).map_err(|error| ConfigError::Syntax(error.to_string()))?;
        config.check()
    }

    pub fn integrations(&self) -> Integrations {
        Integrations {
            metrics: self.metrics.clone(),
            notifications: self.notifications.clone(),
            syslog: self.syslog.clone(),
        }
    }

    /// Checks a configuration that was put together by the program, and writes it as text.
    pub fn assemble(self) -> Result<(Self, String), ConfigError> {
        let config = self.check()?;
        let text = serde_saphyr::to_string(&config)
            .map_err(|error| ConfigError::Syntax(error.to_string()))?;
        Ok((config, text))
    }

    pub(crate) fn check(self) -> Result<Self, ConfigError> {
        let problems = crate::validate::problems(&self);
        if problems.is_empty() {
            Ok(self)
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }
}

#[cfg(test)]
mod detector_tests {
    use super::*;

    fn config(rules: &str) -> Config {
        let text = format!("version: 1\nproxy: {{listen: ['127.0.0.1:8080']}}\nrules: {rules}\n");
        let app = "apps: [{name: shop, domains: [shop.test], upstreams: [a:80]}]";
        Config::parse(&format!("{text}{app}\n")).unwrap()
    }

    #[test]
    fn knows_whether_attacks_are_looked_for() {
        assert!(!config("[]").detects_attacks(None));
        let body = config("[{id: a, name: a, detector: malformed_body, mode: block}]");
        assert!(!body.detects_attacks(None));
        let off = config("[{id: a, name: a, detector: xss, mode: off}]");
        assert!(!off.detects_attacks(None));
        let one = config("[{id: a, name: a, detector: xss, mode: detect, apps: [shop]}]");
        assert!(one.detects_attacks(Some("shop")));
        assert!(!one.detects_attacks(Some("blog")));
    }
}
