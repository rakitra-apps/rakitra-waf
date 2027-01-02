// SPDX-License-Identifier: AGPL-3.0-only
//! Configuration file format, validation and compilation into engine policies.

mod advisor;
mod api;
mod authorities;
mod block_page;
mod bot;
mod compare;
mod compile;
mod config;
mod custom;
mod day;
mod dns;
mod edit;
mod integrations;
mod live;
mod profile;
mod standard;
mod technology;
mod trial;
mod upstream;
mod validate;

pub use advisor::{AdvisorConfig, AdvisorProvider, ChatConfig, ChatMode};
pub use api::{
    ApiConfig, FeedsConfig, GraphQlConfig, GrpcConfig, PatchFeedConfig, RuleSetConfig,
    SchemaConfig, ThreatFeedConfig, WebSocketConfig,
};
pub use authorities::system_authorities;
pub use block_page::{BlockPageConfig, fill};
pub use bot::{
    AntiReplayConfig, BehaviorConfig, BotAction, CaptchaConfig, CaptchaProvider, ChallengeConfig,
    ChallengeWhen, Difficulty, DynamicConfig, GateConfig, GateKind, WaitingRoomConfig,
};
pub use compare::loosened;
pub use compile::{Additions, App, AppAccess, AppException, Panel, Snapshot, rule_set_notes};
pub use config::{
    AcmeChallenge, AcmeConfig, AdminConfig, AppConfig, BackupConfig, BackupSchedule, Balance,
    ClientIpConfig, Config, DetectorName, GeoIpConfig, HealthCheckConfig, LoggingConfig,
    LoginConfig, ModeName, OnEngineError, ProxyConfig, RateLimitConfig, RecordingConfig,
    RemoteConfig, RuleAction, RuleConfig, StorageConfig, Timeouts, TlsConfig, TlsVersion,
    UpdateConfig, UploadConfig, UpstreamConfig, UpstreamTlsConfig, VpnConfig, is_internal,
};
pub use custom::{ConditionConfig, parse_network};
pub use day::Day;
pub use dns::{DnsConfig, DnsKind, DnsProviderConfig};
pub use edit::{
    app_text, edit_acme, edit_advisor, edit_app, edit_backup, edit_data, edit_dns, edit_geoip,
    edit_integrations, edit_live_traffic, edit_remote, edit_rule, edit_vpn, rule_text,
};
pub use integrations::{
    AddressConfig, Integrations, MetricsConfig, NotificationsConfig, SyslogConfig, SyslogFormat,
    SyslogProtocol, TelegramConfig, telegram_api,
};
pub use live::LiveTrafficConfig;
pub use profile::Profile;
pub use rakitra_seclang::Note as RuleNote;
pub use standard::{
    ClusterConfig, ClusterRole, EbpfConfig, KubernetesConfig, PluginConfig, SharedConfig,
};
pub use technology::{TECHNOLOGIES, Technology};
pub use trial::{RuleSyntax, Trial};
pub use upstream::UpstreamAddress;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    /// The file uses a notation in which one part cannot be changed on its own.
    #[error(
        "this part cannot be changed without changing other parts of the configuration \
         file. Edit the YAML directly"
    )]
    Edit,
    #[error("invalid YAML: {0}")]
    Syntax(String),
    /// Every problem found, so that they can be fixed in one go.
    #[error("invalid configuration:\n- {}", .0.join("\n- "))]
    Invalid(Vec<String>),
}
