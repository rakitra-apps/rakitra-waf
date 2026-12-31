// SPDX-License-Identifier: AGPL-3.0-only
//! Types of the management API. Times are milliseconds since 1970, in UTC.

use rakitra_rules::{
    AppConfig, BlockPageConfig, DetectorName, ModeName, Profile, RuleAction, RuleConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Done {
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct EventQuery {
    pub app: Option<String>,
    pub rule: Option<String>,
    /// Kind of rule, as in the statistics.
    pub category: Option<String>,
    pub client: Option<String>,
    /// Two letters, for example `ID`.
    pub country: Option<String>,
    /// `blocked` or `flagged`.
    pub action: Option<String>,
    /// Only events of this incident.
    pub incident: Option<String>,
    pub since_hours: Option<u32>,
    /// Only events after the one with this number, oldest first.
    pub after: Option<i64>,
    pub limit: Option<u32>,
}

/// A request that matched a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Event {
    /// The id visitors see.
    #[schema(example = "RKT-7F3A-91C2")]
    pub id: String,
    /// Increases with each event.
    pub number: i64,
    pub time: i64,
    pub app: String,
    /// `blocked` or `flagged`.
    pub action: String,
    /// The status it was refused with.
    pub status: Option<u16>,
    pub client: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub path: String,
    pub score: u32,
    pub threshold: u32,
    pub rules: Vec<Hit>,
    /// Why the inspection failed.
    pub error: Option<String>,
    /// The attack chain it belongs to. Absent for a moment after it happened.
    pub incident: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Hit {
    pub rule: String,
    /// For example `query:id`.
    pub location: String,
}

/// An event with everything that explains it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EventDetail {
    pub event: Event,
    pub reasons: Vec<Reason>,
    /// Absent when the request was not recorded, or not anymore.
    pub request: Option<RecordedRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Reason {
    pub rule: String,
    /// Name of the rule, when it still exists.
    pub name: Option<String>,
    pub location: String,
    /// In the language of the user.
    pub text: String,
    /// The value around the part that matched, without secrets.
    pub before: String,
    pub matched: String,
    pub after: String,
}

/// Passwords, tokens and cookies are replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    /// Absent when it was too long, a file, or could not be masked.
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Judgement {
    /// `attack`, or `mistake` when a visitor reported it.
    pub verdict: String,
}

/// Similar events that may be mistakes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FalsePositive {
    pub app: String,
    pub method: String,
    /// Ends with `*` when the rest differs between requests.
    pub path: String,
    pub rule: String,
    pub location: String,
    pub events: u64,
    pub clients: u64,
    pub first: i64,
    pub last: i64,
    /// Id of the newest event.
    pub example: String,
    /// Why it is suspected, in the language of the user.
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Exception {
    pub id: i64,
    pub app: String,
    pub path: String,
    pub methods: Vec<String>,
    pub rules: Vec<String>,
    /// The only value the rules ignore. Absent when they are off for the whole request.
    pub location: Option<String>,
    pub owner: String,
    pub reason: String,
    pub event: Option<String>,
    pub created: i64,
    pub expires: i64,
    /// `active`, `expired` or `revoked`.
    pub state: String,
    /// How often it was needed.
    pub used: u64,
    pub last_used: Option<i64>,
}

/// Empty fields are taken from the event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct NewException {
    pub event: Option<String>,
    pub app: Option<String>,
    pub path: Option<String>,
    pub methods: Option<Vec<String>>,
    pub rules: Vec<String>,
    pub location: Option<String>,
    /// Turn the rules off for the whole request instead of one value.
    pub whole_request: bool,
    pub expires_hours: u32,
    pub reason: String,
    /// Only show what would happen.
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExceptionPlan {
    /// Its id is 0 in a dry run.
    pub exception: Exception,
    /// The exception applied to the recorded requests.
    pub impact: Replay,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Extension {
    /// Counted from now.
    pub expires_hours: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct ReplayRequest {
    /// The configuration to try. The active one when absent.
    pub yaml: Option<String>,
    /// Other settings for `app` in that configuration.
    #[schema(value_type = Option<AppConfig>)]
    pub settings: Option<Value>,
    /// Another rule in that configuration, new or in the place of the one with its id.
    #[schema(value_type = Option<RuleConfig>)]
    pub rule: Option<Value>,
    pub app: Option<String>,
    pub since_hours: Option<u32>,
    pub limit: Option<u32>,
    /// Try it as if everything in detect mode would block.
    pub enforce: bool,
    /// Any new text, to ask for the progress with.
    pub id: Option<String>,
}

/// How far a replay is. Both are 0 when it is not running.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReplayProgress {
    pub examined: u64,
    pub total: u64,
}

/// A block page that may not be in use yet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct BlockPagePreview {
    pub settings: BlockPageConfig,
    /// Another image than the one in `settings`, in base64.
    pub logo: Option<String>,
}

/// Recorded requests under the active and another configuration. No request is sent anywhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Replay {
    /// Of the ordinary requests, how many are recorded now. The others are not in the result.
    pub sample_percent: u32,
    /// Recordings in the chosen period.
    pub available: u64,
    pub examined: u64,
    /// Whether all of them were examined.
    pub complete: bool,
    /// Recordings whose body is missing, so the result may be different for them.
    pub without_body: u64,
    /// Requests that could not be evaluated.
    pub errors: u64,
    pub newly_blocked: u64,
    pub newly_allowed: u64,
    /// Of `newly_allowed`, those known to be attacks.
    pub allowed_attacks: u64,
    /// Matched a rule now, but not blocked.
    pub newly_flagged: u64,
    /// Not blocked before, and does not match any rule now.
    pub cleared: u64,
    pub same: u64,
    /// Requests matched by each rule. Only rules with a difference.
    pub rules: Vec<RuleDifference>,
    /// Some of the requests that became blocked or allowed.
    pub samples: Vec<ReplaySample>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RuleDifference {
    pub rule: String,
    pub before: u64,
    pub after: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ReplaySample {
    /// `blocked` or `allowed`.
    pub change: String,
    pub time: i64,
    /// Id of the event, if there was one.
    pub event: Option<String>,
    pub app: String,
    pub method: String,
    pub path: String,
    pub rules: Vec<Hit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Version {
    pub id: i64,
    pub time: i64,
    pub actor: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct VersionDetail {
    pub version: Version,
    pub yaml: String,
    /// Exceptions that were active, one per line.
    pub exceptions: Vec<String>,
}

/// Everything that can be set for one application.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AppDetail {
    pub settings: AppConfig,
    /// Goes with a change, so that it does not overwrite changes of others.
    pub revision: String,
    /// The rules that apply to it.
    pub rules: Vec<AppRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AppRule {
    pub id: String,
    pub name: String,
    /// `block`, `detect` or `off`.
    pub mode: String,
}

/// A new application, or other settings for one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AppChange {
    #[schema(value_type = AppConfig)]
    pub settings: Value,
    /// The one the change is based on. Not checked when absent.
    pub revision: Option<String>,
    pub note: String,
    /// Also adds the rules for this kind of application, which only record.
    pub profile: Option<Profile>,
    /// Sets up automatic certificates for the server, when that was not done yet.
    pub acme: Option<AcmeConsent>,
    /// Used from then on, instead of what `settings` says about the source of the certificate.
    pub certificate: Option<CertificateUpload>,
    /// An image for the block page, in base64. Used from then on instead of the one in `settings`.
    pub logo: Option<String>,
    /// Passwords and secrets of the gate and the CAPTCHA. They are stored apart from the
    /// configuration, or only as a hash.
    pub secrets: AppSecrets,
    /// Only show what would change.
    pub dry_run: bool,
    pub accept_loosening: bool,
}

/// What is not set stays as it is.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AppSecrets {
    /// The shared password of the gate.
    pub gate_password: Option<String>,
    /// The client secret for OIDC.
    pub gate_secret: Option<String>,
    /// The secret key of the CAPTCHA provider.
    pub captcha_secret: Option<String>,
}

impl std::fmt::Debug for AppSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AppSecrets")
    }
}

/// Someone who is locked out after failed logins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct Lock {
    /// Text, because the number does not fit in what browsers count with.
    pub id: String,
    /// The login protection, or `gate` for the login of the gate.
    pub rule: String,
    pub address: String,
    /// The first letter of the username, or `-` when only the address is counted.
    pub account: String,
    pub seconds_left: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AcmeConsent {
    /// Where the authority sends warnings. May be empty.
    pub email: String,
    /// Agreement to the terms of service of the certificate authority.
    pub accept_terms: bool,
}

/// PEM texts. The key never comes back.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CertificateUpload {
    /// The certificate, followed by its intermediates.
    pub certificate: String,
    pub key: String,
}

impl std::fmt::Debug for CertificateUpload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificateUpload")
    }
}

/// What can be chosen for a new application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AppOptions {
    pub profiles: Vec<ProfileInfo>,
    /// Names that people know, each with the profile that fits.
    pub technologies: Vec<TechnologyInfo>,
    /// Whether automatic certificates are possible: the proxy listens for HTTP, or there is a
    /// DNS provider.
    pub http: bool,
    /// Whether the proxy listens for HTTPS.
    pub https: bool,
    /// Whether automatic certificates are set up.
    pub acme: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProfileInfo {
    pub id: Profile,
    pub title: String,
    /// Names of the rules it adds.
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TechnologyInfo {
    pub id: String,
    pub title: String,
    /// Other names to find it by, separated by spaces.
    pub also: String,
    pub profile: Profile,
    /// Worth showing before anybody searches.
    pub popular: bool,
}

/// Asks whether an upstream answers, connecting with the settings of an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpstreamTest {
    #[schema(value_type = AppConfig)]
    pub settings: Value,
    /// Written like in the settings.
    pub address: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UpstreamAnswer {
    /// Absent when there was no answer.
    pub status: Option<u16>,
    pub milliseconds: Option<u64>,
    /// Why it does not work, or may not.
    pub problem: Option<String>,
    /// The id of what the application seems to be built with. A guess.
    #[serde(default)]
    pub technology: Option<String>,
}

/// Whether visitors reach an application, and are protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AppCheck {
    pub domains: Vec<DomainCheck>,
    /// An ordinary request.
    pub visit: RequestCheck,
    /// A harmless request that looks like an attack.
    pub attack: RequestCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DomainCheck {
    pub domain: String,
    /// What DNS says. Empty when the name is not known.
    pub addresses: Vec<String>,
    /// Whether one of them surely belongs to this server. It does not know its public address
    /// behind NAT.
    pub here: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RequestCheck {
    pub passed: bool,
    pub message: String,
    pub status: Option<u16>,
    pub milliseconds: Option<u64>,
    /// Code of the event that it caused.
    pub event: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AppRemoval {
    pub dry_run: bool,
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct ModeChange {
    /// `block`, `detect` or `off`.
    pub mode: String,
    /// Needed for `off`.
    pub reason: String,
    /// Needed for `off`: when the present mode comes back.
    pub hours: Option<u32>,
    pub dry_run: bool,
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RuleSummary {
    pub id: String,
    pub name: String,
    /// Absent for rules with their own condition.
    pub detector: Option<DetectorName>,
    pub mode: ModeName,
    pub action: RuleAction,
    pub score: u32,
    /// All applications when empty.
    pub apps: Vec<String>,
    pub note: Option<String>,
    /// The last day it has an effect, in UTC.
    pub expires: Option<String>,
    pub ended: bool,
    /// Events in the last 7 days. Absent when they cannot be read.
    pub hits: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RuleDetail {
    pub settings: RuleConfig,
    /// Goes with a change, so that it does not overwrite changes of others.
    pub revision: String,
    pub yaml: String,
}

/// A new rule, or other settings for one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct RuleChange {
    #[schema(value_type = RuleConfig)]
    pub settings: Value,
    /// The one the change is based on. Not checked when absent.
    pub revision: Option<String>,
    pub note: String,
    /// Only show what would change.
    pub dry_run: bool,
    pub accept_loosening: bool,
}

/// A rule in one of the two ways to write it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct RuleTextRequest {
    #[schema(value_type = Option<RuleConfig>)]
    pub settings: Option<Value>,
    pub yaml: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RuleText {
    /// Absent when the text is wrong.
    pub settings: Option<RuleConfig>,
    pub yaml: String,
    /// Where the text is wrong, counted from 1.
    pub line: Option<u64>,
    pub error: Option<String>,
}

/// A request that somebody made up, to see whether a rule matches it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct RuleTrialRequest {
    #[schema(value_type = RuleConfig)]
    pub settings: Value,
    pub method: String,
    /// Path and query.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// IP address.
    pub client: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RuleTrial {
    pub matched: bool,
    /// For example `query:id`. Absent when no single value matched.
    pub location: Option<String>,
    /// Each comparison in the condition, whether the rule matched or not.
    pub comparisons: Vec<Comparison>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Comparison {
    /// Its number in the condition: `2`, or `2.1` inside a group.
    pub place: String,
    pub holds: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AccessOverview {
    pub entries: Vec<AccessEntry>,
    /// The GeoIP databases in use.
    pub databases: Vec<GeoDatabase>,
}

/// Someone who is refused or allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AccessEntry {
    /// Absent when it is in the configuration file, and can only be changed there.
    pub id: Option<i64>,
    /// All applications when absent.
    pub app: Option<String>,
    /// `ip`, `country` or `asn`.
    pub kind: String,
    /// `deny`, `allow`, or `only` for countries that are the only ones allowed.
    pub list: String,
    pub value: String,
    pub owner: String,
    pub reason: String,
    pub created: Option<i64>,
    /// Stays until someone removes it when absent.
    pub expires: Option<i64>,
    /// How often it refused a request.
    pub used: Option<u64>,
    pub last_used: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GeoDatabase {
    /// `country` or `asn`.
    pub kind: String,
    /// What its maker calls it.
    pub name: String,
    pub built: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AccessChange {
    /// All applications when absent.
    pub app: Option<String>,
    /// `ip`, `country` or `asn`.
    pub kind: String,
    /// `deny`, `allow` or `only`.
    pub list: String,
    pub values: Vec<String>,
    /// More of them, one per line, each perhaps with its own reason in the second column.
    pub csv: Option<String>,
    pub reason: String,
    /// Counted from now. Without an end when absent.
    pub expires_hours: Option<u32>,
    /// The address the person works from, if the server cannot see it.
    pub own_address: Option<String>,
    /// Only show what would happen.
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct AccessRemoval {
    pub ids: Vec<i64>,
    pub own_address: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AccessPlan {
    /// What is added or removed. New entries have no id in a dry run.
    pub entries: Vec<AccessEntry>,
    /// The change applied to the recorded requests. Only in a dry run.
    pub impact: Option<Replay>,
    pub warnings: Vec<String>,
}

/// A new configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct Change {
    pub yaml: String,
    pub note: String,
    /// Only show what would change.
    pub dry_run: bool,
    /// Needed when the change protects less (BR-01).
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct Rollback {
    pub version: i64,
    pub dry_run: bool,
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Plan {
    pub applied: bool,
    /// The new version.
    pub version: Option<i64>,
    /// Unified diff. Empty when nothing changes.
    pub diff: String,
    /// How it protects less, in the language of the user.
    pub loosened: Vec<String>,
    pub warnings: Vec<String>,
}

/// Whether a rule that only records could block (EZ-09). People decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Readiness {
    pub app: String,
    pub rule: String,
    pub name: String,
    /// `ready`, `review` or `waiting`.
    pub state: String,
    /// In the language of the user.
    pub why: String,
    /// Days with traffic since the rule became what it is now.
    pub days: u64,
    pub requests: u64,
    pub events: u64,
}

/// Something `doctor` checked (EZ-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    /// `critical`, `medium`, `info` or `ok`.
    pub level: String,
    pub app: Option<String>,
    pub title: String,
    /// What was seen.
    pub evidence: String,
    /// What could happen. Empty when it is fine.
    pub impact: String,
    /// How to fix it. Empty when it is fine.
    pub fix: String,
}

/// Year, month and day of a time.
pub fn civil_date(time: i64) -> (i64, i64, i64) {
    // Days since 0000-03-01, in eras of 400 years. Years start in March, so that the leap day
    // is the last one.
    let days = time.div_euclid(24 * 60 * 60 * 1000) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year + era * 400 + i64::from(month <= 2), month, day)
}

/// One threat feed and what it holds now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct FeedStatus {
    pub name: String,
    pub mode: String,
    pub addresses: u64,
    /// Seconds since 1970 of the last download.
    pub updated: Option<i64>,
}

/// A virtual patch of the accepted package, or one that is applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct PatchInfo {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    /// The mode it is applied in, when it is.
    pub applied: Option<String>,
    /// The package has another condition than the applied one.
    pub changed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct Feeds {
    pub threat: Vec<FeedStatus>,
    pub patch_version: u64,
    pub patches: Vec<PatchInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PatchChoice {
    /// `block` or `detect`. Absent removes the patch.
    pub mode: Option<String>,
}

/// Where an approved schema was saved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SchemaFile {
    pub path: String,
}

/// One line of a rule set that has no effect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SkippedLine {
    pub file: String,
    pub line: u64,
    pub rule: Option<u64>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct RuleSetInfo {
    pub id: String,
    pub path: String,
    pub mode: String,
    pub paranoia: u8,
    /// Rules that are used.
    pub rules: u64,
    pub skipped: Vec<SkippedLine>,
    /// Why the set cannot be read.
    pub error: Option<String>,
}

/// How the servers of a cluster stand.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct ClusterStatus {
    /// `controller` or `node`. Absent on a single server.
    pub role: Option<String>,
    /// Of the configuration that is distributed, or that this node runs.
    pub revision: String,
    /// On a node: where the configuration comes from, and when it last asked successfully.
    pub controller: Option<String>,
    pub synced: Option<i64>,
    pub problem: String,
    /// On the control plane.
    pub nodes: Vec<NodeStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct NodeStatus {
    pub name: String,
    /// Whether it runs the newest configuration.
    pub current: bool,
    /// Absent when it did not connect since the control plane started.
    pub seen: Option<i64>,
    pub version: String,
    pub problem: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_dates() {
        const DAY: i64 = 24 * 60 * 60 * 1000;
        assert_eq!(civil_date(0), (1970, 1, 1));
        assert_eq!(civil_date(-1), (1969, 12, 31));
        assert_eq!(civil_date(11_016 * DAY), (2000, 2, 29));
        assert_eq!(civil_date(20_814 * DAY), (2026, 12, 27));
    }
}
