// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use rakitra_api::{GraphQl, GraphQlLimits, Grpc, OpenApi};

use rakitra_detect::{
    CommandInjection, Crlf, CrossSiteScripting, DataLeak, ErrorLeak, Ldap, MalformedBody,
    PathTraversal, SqlInjection, Ssrf, Upload, UploadPolicy, Webshell, XPath, Xxe,
};
use rakitra_engine::{
    Access, AccessEntries, AccessEntry, Check, Detector, Effect, Endpoint, Exception, Inspection,
    Limits, Location, Masker, Match, Mode, Policy, Rule, Source,
};
use rakitra_seclang::{Loader, Note, Options, RuleSetFile};

use crate::ConfigError;
use crate::api::RuleSetConfig;
use crate::config::{
    AccessDefault, AcmeConfig, AppConfig, Config, DetectorName, GeoIpConfig, ModeName,
    RemoteConfig, RuleAction, RuleConfig, UploadConfig,
};
use crate::custom::CustomRule;
use crate::day::Day;
use crate::standard::PluginConfig;

/// Everything the data plane needs, compiled once and then shared read-only.
pub struct Snapshot {
    pub apps: Vec<App>,
    pub acme: Option<AcmeConfig>,
    /// Domains of the panel that need a certificate from `acme`.
    pub panel_names: Vec<String>,
    /// Absent unless the panel is reached through the proxy.
    panel: Option<Panel>,
    pub masker: Masker,
    pub access_log: bool,
    pub https_port: u16,
    pub geoip: GeoIpConfig,
    pub body_memory_mb: u32,
    /// The file with the address of the shared rate limits.
    pub shared_redis: Option<std::path::PathBuf>,
    by_domain: HashMap<String, usize>,
}

/// The panel, when the proxy passes its requests on.
pub struct Panel {
    /// Who may connect, and through which proxies.
    pub remote: RemoteConfig,
    /// Where the control plane waits for them.
    pub socket: std::path::PathBuf,
}

/// An exception and the application it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppException {
    pub app: String,
    pub exception: Exception,
}

/// An entry of an access list, and the application it is for. All of them when absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAccess {
    pub app: Option<String>,
    pub entry: AccessEntry,
}

/// What people added while the server was running, outside the configuration file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Additions {
    pub exceptions: Vec<AppException>,
    pub access: Vec<AppAccess>,
    /// Rules of virtual patch packages that a person approved (DT-14).
    pub patches: Vec<RuleConfig>,
    /// The addresses of each threat feed, by its name (DT-15).
    pub threats: HashMap<String, Arc<Vec<IpNet>>>,
}

pub struct App {
    pub config: AppConfig,
    pub policy: Policy,
}

impl Snapshot {
    /// Compiles only what is in the configuration.
    pub fn compile(config: &Config) -> Result<Self, ConfigError> {
        Self::compile_with(config, &Additions::default())
    }

    /// Additions for applications that no longer exist have no effect.
    pub fn compile_with(config: &Config, additions: &Additions) -> Result<Self, ConfigError> {
        let apps = config
            .apps
            .iter()
            .map(|app| {
                Ok(App {
                    config: app.clone(),
                    policy: policy(app, config, additions)?,
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let by_domain = apps
            .iter()
            .enumerate()
            .flat_map(|(index, app)| {
                app.config
                    .domains
                    .iter()
                    .map(move |domain| (domain.to_ascii_lowercase(), index))
            })
            .collect();
        Ok(Self {
            apps,
            geoip: config.geoip.clone(),
            body_memory_mb: config.proxy.body_memory_mb,
            acme: config.acme.clone(),
            panel_names: (config.admin.remote.as_ref())
                .filter(|remote| remote.acme)
                .map(|remote| remote.names.clone())
                .unwrap_or_default(),
            panel: config.shared_panel().map(|remote| Panel {
                remote: remote.clone(),
                socket: config.admin.panel_socket(),
            }),
            masker: Masker::new(&config.logging.mask),
            access_log: config.logging.access,
            https_port: config.proxy.https_port,
            shared_redis: config
                .shared_limits
                .as_ref()
                .map(|shared| shared.redis_file.clone()),
            by_domain,
        })
    }

    /// The panel, when this host name without port is one of its names.
    pub fn panel(&self, host: &str) -> Option<&Panel> {
        let known = |name: &String| name.eq_ignore_ascii_case(host);
        let panel = self.panel.as_ref();
        panel.filter(|panel| panel.remote.names.iter().any(known))
    }

    /// Index into [`Self::apps`] for a host name without port.
    pub fn find(&self, host: &str) -> Option<usize> {
        let host = host.to_ascii_lowercase();
        let exact = self.by_domain.get(&host);
        // One label, like in certificates.
        let below = || {
            let (_, parent) = host.split_once('.')?;
            self.by_domain.get(&format!("*.{parent}"))
        };
        exact.or_else(below).copied()
    }
}

fn policy(app: &AppConfig, config: &Config, additions: &Additions) -> Result<Policy, ConfigError> {
    let limits = &app.limits;
    let access = &app.access;
    let entries = additions.access.iter();
    let entries = entries.filter(|item| item.app.as_ref().is_none_or(|name| *name == app.name));
    let endpoints = app.endpoints.iter().map(|endpoint| Endpoint {
        path: endpoint.path.clone(),
        methods: endpoint.methods.clone(),
        mode: endpoint.mode.map(Into::into),
        rules: endpoint
            .rules
            .iter()
            .map(|(id, mode)| (id.clone(), (*mode).into()))
            .collect(),
    });
    let mine = |apps: &[String]| apps.is_empty() || apps.contains(&app.name);
    let mut rules = config
        .rules
        .iter()
        .chain(&additions.patches)
        .filter(|rule| mine(&rule.apps))
        .map(rule)
        .collect::<Result<Vec<_>, _>>()?;
    for set in config.rule_sets.iter().filter(|set| mine(&set.apps)) {
        let compiled = rule_set(set).map_err(|problem| {
            ConfigError::Invalid(vec![format!("rule_sets \"{}\": {problem}", set.id)])
        })?;
        rules.push(plain(&set.id, set.mode, Check::Set(Box::new(compiled))));
    }
    for feed in &config.feeds.threat {
        let Some(networks) = additions.threats.get(&feed.name) else {
            continue;
        };
        let check = Check::Request(Box::new(Threat {
            networks: networks.clone(),
            allow: access.allow.clone(),
        }));
        rules.push(plain(&format!("threat-{}", feed.name), feed.mode, check));
    }
    for plugin in config.plugins.iter().filter(|plugin| mine(&plugin.apps)) {
        rules.push(plugin_rule(plugin)?);
    }
    protocols(app, &mut rules)?;
    Ok(Policy {
        mode: app.mode.into(),
        threshold: app.threshold,
        limits: Limits {
            url_bytes: limits.url_bytes,
            headers: limits.headers,
            header_bytes: limits.header_bytes,
            parameters: limits.parameters,
            depth: limits.depth,
            body_bytes: limits.body_bytes,
            text_bytes: limits.text_bytes,
            time: Duration::from_millis(limits.inspection_ms),
        },
        access: Access {
            allow: access.allow.clone(),
            deny: access.deny.clone(),
            only_allowed: access.default == AccessDefault::Deny,
            deny_countries: access.deny_countries.clone(),
            only_countries: access.only_countries.clone(),
            deny_asns: access.deny_asns.clone(),
            entries: AccessEntries::new(entries.map(|item| item.entry.clone())),
        },
        endpoints: endpoints.collect(),
        exceptions: additions
            .exceptions
            .iter()
            .filter(|item| item.app == app.name)
            .map(|item| item.exception.clone())
            .collect(),
        rules,
    })
}

/// A rule that blocks by itself, without a score.
fn plain(id: &str, mode: ModeName, check: Check) -> Rule {
    Rule {
        id: id.to_owned(),
        name: id.to_owned(),
        effect: Effect::Block,
        mode: mode.into(),
        expires: None,
        check,
    }
}

fn plugin_rule(config: &PluginConfig) -> Result<Rule, ConfigError> {
    let failed = |problem: String| {
        ConfigError::Invalid(vec![format!("plugins \"{}\": {problem}", config.name)])
    };
    let bytes = std::fs::read(&config.file)
        .map_err(|error| failed(format!("{}: {error}", config.file.display())))?;
    let limits = rakitra_plugin::Limits {
        memory_bytes: config.memory_mb as usize * 1024 * 1024,
        fuel: u64::from(config.fuel_millions) * 1_000_000,
    };
    let plugin = rakitra_plugin::Plugin::load(&bytes, limits, config.settings.clone())
        .map_err(|error| failed(error.to_string()))?;
    let mut rule = plain(
        &format!("plugin-{}", config.name),
        config.mode,
        Check::Request(Box::new(plugin)),
    );
    rule.effect = match config.action {
        RuleAction::Score => Effect::Score(config.score),
        RuleAction::Block => Effect::Block,
        RuleAction::Allow => Effect::Allow,
    };
    Ok(rule)
}

/// The checks of `api`, which are rules so that modes and exceptions work for them.
fn protocols(app: &AppConfig, rules: &mut Vec<Rule>) -> Result<(), ConfigError> {
    let Some(api) = &app.api else { return Ok(()) };
    let failed = |what: &str, problem: String| {
        ConfigError::Invalid(vec![format!(
            "application \"{}\": api.{what}: {problem}",
            app.name
        )])
    };
    let read = |what: &str, path: &Path| {
        std::fs::read(path).map_err(|error| failed(what, format!("{}: {error}", path.display())))
    };
    if let Some(graphql) = &api.graphql {
        let check = Box::new(GraphQl {
            path: graphql.path.clone(),
            limits: GraphQlLimits {
                depth: graphql.max_depth,
                complexity: graphql.max_complexity,
                batch: graphql.max_batch,
                introspection: graphql.introspection,
            },
        });
        rules.push(plain("graphql", graphql.mode, Check::Request(check)));
    }
    if let Some(grpc) = &api.grpc
        && let Some(path) = &grpc.descriptor
    {
        let bytes = read("grpc", path)?;
        let check = Grpc::from_descriptor(&bytes).map_err(|problem| failed("grpc", problem))?;
        rules.push(plain("grpc", grpc.mode, Check::Request(Box::new(check))));
    }
    if let Some(schema) = &api.schema
        && let Some(path) = &schema.file
    {
        let text = String::from_utf8(read("schema", path)?)
            .map_err(|_| failed("schema", "not text".into()))?;
        let check = OpenApi::parse(&text).map_err(|problem| failed("schema", problem))?;
        rules.push(plain(
            "openapi",
            schema.mode,
            Check::Request(Box::new(check)),
        ));
    }
    Ok(())
}

/// Refuses the addresses of one threat feed, except those an allow list names.
struct Threat {
    networks: Arc<Vec<IpNet>>,
    allow: Vec<IpNet>,
}

impl Detector for Threat {
    fn inspect(&self, input: &Inspection<'_>) -> Result<Option<Match>, String> {
        let listed = |ip: IpAddr| {
            self.networks.iter().any(|net| net.contains(&ip))
                && !self.allow.iter().any(|net| net.contains(&ip))
        };
        Ok(input
            .request
            .client
            .ip
            .filter(|ip| listed(*ip))
            .map(|_| Match {
                location: Location::new(Source::Request, "ip"),
            }))
    }
}

/// Large sets take a while to compile, and are compiled again only when their files change.
fn rule_set(set: &RuleSetConfig) -> Result<Arc<RuleSetFile>, String> {
    type Key = (std::path::PathBuf, u8, u32);
    type Cache = Option<HashMap<Key, (SystemTime, Arc<RuleSetFile>)>>;
    static CACHE: Mutex<Cache> = Mutex::new(None);
    let key = (set.path.clone(), set.paranoia, set.threshold);
    let changed = latest_change(&set.path, 0);
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    let cache = cache.get_or_insert_default();
    if let Some((_, compiled)) = cache.get(&key).filter(|(known, _)| *known == changed) {
        return Ok(compiled.clone());
    }
    let options = Options {
        paranoia: set.paranoia,
        threshold: set.threshold,
    };
    let compiled = Loader::load(&set.path, options)?;
    if compiled.is_empty() {
        return Err("none of the rules can be used".into());
    }
    let compiled = Arc::new(compiled);
    cache.insert(key, (changed, compiled.clone()));
    Ok(compiled)
}

fn latest_change(path: &Path, depth: u8) -> SystemTime {
    let own = std::fs::metadata(path)
        .and_then(|found| found.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let Some(entries) = std::fs::read_dir(path).ok().filter(|_| depth < 2) else {
        return own;
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| latest_change(&entry.path(), depth + 1))
        .fold(own, SystemTime::max)
}

/// What of a rule set has no effect, and why.
pub fn rule_set_notes(set: &RuleSetConfig) -> Result<(usize, Vec<Note>), String> {
    rule_set(set).map(|compiled| (compiled.len(), compiled.notes().to_vec()))
}

pub(crate) fn rule(rule: &RuleConfig) -> Result<Rule, ConfigError> {
    let check = match (&rule.detector, &rule.when) {
        (Some(name), None) => detector(*name, rule.upload.as_ref()),
        (None, Some(condition)) => CustomRule::compile(condition)
            .map(|rule| Check::Request(Box::new(rule)))
            .map_err(|error| invalid(rule, &error))?,
        _ => return Err(invalid(rule, "set detector or when")),
    };
    Ok(Rule {
        id: rule.id.clone(),
        name: rule.name.clone(),
        effect: match rule.action {
            RuleAction::Score => Effect::Score(rule.score),
            RuleAction::Block => Effect::Block,
            RuleAction::Allow => Effect::Allow,
        },
        mode: rule.mode.into(),
        expires: rule.expires.map(Day::end),
        check,
    })
}

fn invalid(rule: &RuleConfig, problem: &str) -> ConfigError {
    ConfigError::Invalid(vec![format!("rule \"{}\": {problem}", rule.id)])
}

fn detector(name: DetectorName, upload: Option<&UploadConfig>) -> Check {
    Check::Request(match name {
        DetectorName::DataLeak => return Check::Response(Box::new(DataLeak)),
        DetectorName::ErrorLeak => return Check::Response(Box::new(ErrorLeak)),
        DetectorName::CommandInjection => Box::new(CommandInjection),
        DetectorName::Crlf => Box::new(Crlf),
        DetectorName::LdapInjection => Box::new(Ldap),
        DetectorName::MalformedBody => Box::new(MalformedBody),
        DetectorName::PathTraversal => Box::new(PathTraversal),
        DetectorName::SqlInjection => Box::new(SqlInjection),
        DetectorName::Ssrf => Box::new(Ssrf),
        DetectorName::Upload => Box::new(Upload(upload.map(upload_policy).unwrap_or_default())),
        DetectorName::Webshell => Box::new(Webshell),
        DetectorName::XpathInjection => Box::new(XPath),
        DetectorName::Xss => Box::new(CrossSiteScripting),
        DetectorName::Xxe => Box::new(Xxe),
    })
}

fn upload_policy(config: &UploadConfig) -> UploadPolicy {
    let clean = |list: &[String]| {
        list.iter()
            .map(|item| item.trim_start_matches('.').to_ascii_lowercase())
            .collect()
    };
    UploadPolicy {
        max_bytes: config.max_bytes,
        allow: clean(&config.allow_extensions),
        deny: clean(&config.deny_extensions),
    }
}

impl From<ModeName> for Mode {
    fn from(mode: ModeName) -> Self {
        match mode {
            ModeName::Block => Self::Block,
            ModeName::Detect => Self::Detect,
            ModeName::Off => Self::Off,
        }
    }
}
