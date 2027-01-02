// SPDX-License-Identifier: AGPL-3.0-only
//! Everything that can be managed. The web panel, CLI and TUI all end up here, so that they
//! follow the same rules (BRD 6.7).

mod access;
mod advisor;
mod apps;
mod backup;
mod block_page;
mod certificates;
mod cluster;
mod data;
mod dns;
mod feeds;
mod geoip;
mod incidents;
mod integrations;
mod kubernetes;
mod links;
mod metrics;
mod networks;
mod observe;
mod onboarding;
mod remote;
mod rules;
mod schema;
mod statistics;
mod traffic;
mod update;

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use rakitra_client::{
    App, AuditEntry, Change, Done, Event, EventDetail, EventQuery, Exception, ExceptionPlan,
    Extension, FalsePositive, Finding, Hit, Judgement, NewException, Plan, Readiness, Reason,
    RecordedRequest, Reloaded, Replay, ReplayProgress, ReplayRequest, Rollback, Version,
    VersionDetail,
};
use rakitra_proxy::{GeoDatabase, IssueProblem, Locked, Origin};
use rakitra_rules::{
    AppException, Config, ConfigError, ModeName, RuleAction, RuleConfig, Snapshot, loosened,
};
use tokio::sync::{Mutex, OnceCell, Semaphore, watch};

pub(crate) use access::Own;
pub use cluster::{Saved, saved_bundle};
pub(crate) use metrics::CONTENT_TYPE as METRICS_TYPE;

use crate::doctor;
use crate::replay::{self, Comparison};
use crate::store::{
    self, Audit, AuditFilter, DAY, EventFilter, Group, GroupKey, HOUR, Recorder, Store, StoreError,
    StoredException, StoredVersion, now,
};

/// How often is checked whether protection has to come back.
const CHECK: Duration = Duration::from_secs(30);
/// Period in which false positives are looked for.
pub(crate) const RECENT: i64 = 7 * DAY;
/// Clients from which a group is suspicious. One person can always be an attacker.
const SUSPICIOUS_CLIENTS: u64 = 3;
const READY_DAYS: u64 = 7;
const READY_REQUESTS: u64 = 1000;
const MAX_EXCEPTION_HOURS: u32 = 365 * 24;
/// Longest value that is shown around a match.
pub(crate) const CONTEXT: usize = 60;

/// Why something was not done, in the language of the user.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    /// Possible, but only if a person agrees.
    #[error("{0}")]
    NeedsConsent(String),
    #[error("{0}")]
    Unavailable(String),
    /// Nobody is logged in, or the credentials are wrong.
    #[error("{0}")]
    Unauthenticated(String),
    #[error("{0}")]
    Forbidden(String),
    /// Too many attempts.
    #[error("{0}")]
    Throttled(String),
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<ConfigError> for Refusal {
    fn from(error: ConfigError) -> Self {
        Self::Invalid(error.to_string())
    }
}

type Outcome<T> = Result<T, Refusal>;

/// The running proxy.
pub trait DataPlane: Send + Sync + 'static {
    fn apps(&self) -> Vec<App>;
    /// Starts using a configuration, or keeps the current one when that fails. May block.
    /// Returns problems that did not prevent it.
    fn replace(&self, snapshot: Snapshot) -> Result<Vec<String>, String>;
    /// The GeoIP databases it uses.
    fn databases(&self) -> Vec<GeoDatabase>;
    /// Where an address comes from.
    fn origin(&self, ip: IpAddr) -> Origin;
    /// Who is locked out after failed logins.
    fn locks(&self) -> Vec<Locked>;
    /// Returns whether there was such a lock.
    fn unlock(&self, id: u64) -> bool;
    /// What was learned about the API of an application, as an OpenAPI document.
    fn schema(&self, app: &str) -> Option<serde_json::Value>;
    /// Uses a certificate and its key, both PEM, for the panel at the address of the proxy.
    fn set_panel_certificate(&self, chain: &[u8], key: &[u8]) -> Result<(), String>;
    /// Why the panel has no certificate from Let's Encrypt.
    fn panel_problem(&self) -> Option<IssueProblem> {
        None
    }
}

pub struct Manager {
    path: PathBuf,
    /// Configuration the process was started with. Its addresses cannot change while running.
    started: Config,
    plane: Arc<dyn DataPlane>,
    recorder: Arc<Recorder>,
    store: OnceCell<Store>,
    /// Held during changes, so that they happen one after the other.
    active: Mutex<Active>,
    /// Held while a backup is made or prepared for a restore.
    backups: Mutex<()>,
    /// What the last check for updates found.
    available: std::sync::Mutex<Option<crate::update::Index>>,
    /// When the last backup failed, and why.
    backup_error: std::sync::Mutex<Option<(i64, String)>>,
    replays: Semaphore,
    /// Statistics that are computed at the same time.
    statistics: Semaphore,
    tops: std::sync::Mutex<statistics::Recent>,
    /// The id of the running replay, and how far it is.
    progress: std::sync::Mutex<Option<(String, ReplayProgress)>>,
    metrics: metrics::Listener,
    vpn: crate::vpn::Listener,
    watch: std::sync::Mutex<networks::Watch>,
    listed: dns::Listed,
    observer: observe::Observer,
    /// Names of the nodes that may connect, of the active configuration.
    nodes: std::sync::Mutex<Vec<String>>,
    registry: rakitra_cluster::Registry,
    built: cluster::Built,
    followed: std::sync::Mutex<cluster::Followed>,
}

/// Forgets the progress of a replay, also of one that was cancelled.
struct Shown<'a>(&'a std::sync::Mutex<Option<(String, ReplayProgress)>>);

impl Drop for Shown<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

#[derive(Clone)]
struct Active {
    yaml: String,
    config: Config,
}

impl Manager {
    /// `yaml` is the text `config` was read from.
    pub fn new(
        path: &Path,
        yaml: String,
        config: Config,
        plane: Arc<dyn DataPlane>,
        recorder: Arc<Recorder>,
    ) -> Self {
        let config_nodes = config.cluster.clone();
        let observer = observe::Observer::default();
        observer.configure(&config.ebpf);
        Self {
            path: path.to_owned(),
            started: config.clone(),
            metrics: metrics::Listener::new(config.metrics.clone()),
            vpn: crate::vpn::Listener::new(&config.admin),
            watch: std::sync::Mutex::default(),
            listed: dns::Listed::default(),
            observer,
            plane,
            recorder,
            store: OnceCell::new(),
            active: Mutex::new(Active { yaml, config }),
            replays: Semaphore::new(1),
            backups: Mutex::new(()),
            backup_error: std::sync::Mutex::default(),
            available: std::sync::Mutex::default(),
            statistics: Semaphore::new(2),
            tops: std::sync::Mutex::default(),
            progress: std::sync::Mutex::new(None),
            nodes: std::sync::Mutex::new(node_names(&config_nodes)),
            registry: rakitra_cluster::Registry::default(),
            built: cluster::Built::default(),
            followed: std::sync::Mutex::default(),
        }
    }

    /// Opens the database and writes events to it until `shutdown` becomes true. The proxy also
    /// works without a database.
    pub async fn run(&self, shutdown: watch::Receiver<bool>) {
        let recorder = &self.recorder;
        tokio::join!(
            self.work(shutdown.clone()),
            recorder.syslog.run(shutdown.clone()),
            recorder.alerts.run(
                || self.plane.apps(),
                || recorder.blocked(),
                shutdown.clone()
            ),
            self.serve_metrics(shutdown),
        );
    }

    async fn work(&self, shutdown: watch::Receiver<bool>) {
        // Before the recorder starts, so that the first events are not lost.
        let first = self.connect().await;
        let record = self.recorder.run(&self.store, shutdown.clone());
        tokio::join!(
            record,
            self.upkeep(first, shutdown.clone()),
            self.group_events(shutdown),
        );
    }

    async fn connect(&self) -> bool {
        match Store::connect(&self.started.storage).await {
            Ok(store) => {
                let _ = self.store.set(store);
                true
            }
            Err(error) => {
                tracing::error!(%error,
                    "no storage: events, exceptions and history are unavailable");
                false
            }
        }
    }

    /// What happens regularly once there is storage. A database on another server may come later.
    async fn upkeep(&self, mut connected: bool, mut shutdown: watch::Receiver<bool>) {
        let late = !connected;
        while !connected {
            // A file of its own does not get better by waiting.
            if self.started.storage.postgres_file.is_none() {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(CHECK) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
            connected = self.connect().await;
        }
        let Some(store) = self.store.get() else {
            return;
        };
        // A follower gets its configuration from elsewhere and does not write its history.
        let follows = self.started.follows().is_some();
        if !follows {
            if late && let Err(error) = self.reapply(store).await {
                tracing::error!(%error, "exceptions and access lists were not loaded");
            }
            if let Err(error) = self.remember_start(store).await {
                tracing::error!(%error, "the configuration was not added to the history");
            }
        }
        self.remember_restore().await;
        self.remember_update().await;
        loop {
            if !follows {
                self.end_pauses(store).await;
                self.scheduled_backup().await;
                self.update_threats().await;
            }
            self.watch_dns(follows).await;
            tokio::select! {
                () = tokio::time::sleep(CHECK) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }

    /// Applies what the database adds to the configuration.
    async fn reapply(&self, store: &Store) -> Outcome<()> {
        let active = self.active.lock().await;
        let exceptions = store.exceptions().await?;
        self.activate(&active.config, &exceptions).await?;
        Ok(())
    }

    /// Starts using a configuration that does not come from the file of this server.
    pub(crate) async fn adopt(
        &self,
        yaml: String,
        config: Config,
        mut additions: rakitra_rules::Additions,
    ) -> Outcome<Vec<String>> {
        let mut active = self.active.lock().await;
        crate::load_feeds(&config, &mut additions);
        let snapshot = Snapshot::compile_with(&config, &additions)?;
        let plane = self.plane.clone();
        let warnings = tokio::task::spawn_blocking(move || plane.replace(snapshot))
            .await
            .unwrap_or_else(|error| Err(error.to_string()))
            .map_err(Refusal::Invalid)?;
        self.recorder.configure(&config);
        self.metrics.configure(config.metrics.as_ref());
        self.vpn.configure(&config.admin);
        self.observer.configure(&config.ebpf);
        *active = Active { yaml, config };
        Ok(warnings)
    }

    /// Where the configuration comes from, when it cannot be changed here.
    pub(crate) fn follows(&self) -> Option<&'static str> {
        self.started.follows()
    }

    async fn remember_start(&self, store: &Store) -> Result<(), StoreError> {
        let active = self.active.lock().await;
        let last = store.versions(1).await?;
        if last.first().is_none_or(|last| last.yaml != active.yaml) {
            let exceptions = running(&store.exceptions().await?);
            store
                .commit(&exceptions, "system", "loaded at startup", &active.yaml)
                .await?;
        }
        Ok(())
    }

    pub(crate) fn store(&self) -> Outcome<&Store> {
        self.store.get().ok_or_else(|| {
            Refusal::Unavailable(format!(
                "storage {} is not available, check the log",
                self.started.storage.path.display()
            ))
        })
    }

    /// Also sent to a SIEM, which happens without a database as well.
    pub(crate) async fn add_audit(&self, entry: &store::Audit) -> Outcome<()> {
        self.recorder.syslog.audit(entry);
        Ok(self.store()?.add_audit(entry).await?)
    }

    /// The configuration that is used now.
    pub(crate) async fn config(&self) -> Config {
        self.active.lock().await.config.clone()
    }

    pub fn apps(&self) -> Vec<App> {
        self.plane.apps()
    }

    // Configuration

    /// Reads the configuration file again.
    pub async fn reload(&self, actor: &str) -> Outcome<Reloaded> {
        if let Some(source) = self.follows() {
            return Err(Refusal::Invalid(format!(
                "the configuration comes from {source}"
            )));
        }
        let mut active = self.active.lock().await;
        let outcome = self.reload_file(&mut active, actor).await;
        match &outcome {
            Ok(done) => tracing::info!(apps = done.apps, warnings = ?done.warnings, "reloaded"),
            Err(error) => tracing::error!(%error, "reload rejected, configuration unchanged"),
        }
        outcome
    }

    async fn reload_file(&self, active: &mut Active, actor: &str) -> Outcome<Reloaded> {
        let yaml = Config::read(&self.path)?;
        let config = Config::parse(&yaml)?;
        let exceptions = match self.store.get() {
            Some(store) => store.exceptions().await?,
            None => Vec::new(),
        };
        let mut warnings = self.activate(&config, &exceptions).await?;
        for change in loosened(&active.config, &config) {
            warnings.push(format!("protection weakened: {change}"));
        }
        if let Some(store) = self.store.get()
            && yaml != active.yaml
        {
            store
                .commit(&running(&exceptions), actor, "loaded from file", &yaml)
                .await?;
        }
        let apps = config.apps.len();
        *active = Active { yaml, config };
        Ok(Reloaded { apps, warnings })
    }

    /// Makes the proxy use a configuration with the exceptions that are active in the list.
    async fn activate(
        &self,
        config: &Config,
        exceptions: &[StoredException],
    ) -> Outcome<Vec<String>> {
        let access = match self.store.get() {
            Some(store) => store.access().await?,
            None => Vec::new(),
        };
        let mut additions = store::additions(exceptions, &access);
        crate::load_feeds(config, &mut additions);
        let snapshot = Snapshot::compile_with(config, &additions)?;
        let plane = self.plane.clone();
        let mut warnings = tokio::task::spawn_blocking(move || plane.replace(snapshot))
            .await
            .unwrap_or_else(|error| Err(error.to_string()))
            .map_err(Refusal::Invalid)?;
        self.recorder.configure(config);
        self.metrics.configure(config.metrics.as_ref());
        self.vpn.configure(&config.admin);
        self.observer.configure(&config.ebpf);
        *self.nodes.lock().unwrap_or_else(PoisonError::into_inner) = node_names(&config.cluster);
        warnings.extend(integrations::warnings(config).await);
        warnings.extend(advisor::warning(&config.advisor).await);
        let (old, now) = (&self.started, config);
        if old.proxy.listen != now.proxy.listen || old.proxy.listen_tls != now.proxy.listen_tls {
            warnings.push("proxy address changes take effect after a restart".into());
        }
        // Behind the proxy and in the VPN, the panel opens and closes at once.
        let bound = |config: &Config| {
            let mut admin = config.admin.clone();
            admin.remote = admin.remote.filter(|_| config.shared_panel().is_none());
            admin.vpn = None;
            admin
        };
        if bound(old) != bound(now) {
            warnings.push("changes to the admin section take effect after a restart".into());
        }
        if old.storage.path != now.storage.path {
            warnings.push("storage.path changes take effect after a restart".into());
        }
        Ok(warnings)
    }

    pub async fn apply(&self, change: &Change, actor: &str) -> Outcome<Plan> {
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &change.yaml,
            exceptions: running(&all),
            note: match change.note.trim() {
                "" => "configuration applied",
                note => note,
            },
            actor,
        };
        self.change(
            &mut active,
            store,
            all,
            target,
            change.dry_run,
            change.accept_loosening,
        )
        .await
    }

    /// Goes back to an earlier version, as a new version (EZ-07).
    pub async fn rollback(&self, change: &Rollback, actor: &str) -> Outcome<Plan> {
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let version = self.stored_version(change.version).await?;
        let all = store.exceptions().await?;
        let note = format!("restored version {}", version.id);
        let time = now();
        let target = Target {
            yaml: &version.yaml,
            exceptions: version
                .exceptions
                .iter()
                .copied()
                .filter(|(_, expires)| *expires > time)
                .collect(),
            note: &note,
            actor,
        };
        self.change(
            &mut active,
            store,
            all,
            target,
            change.dry_run,
            change.accept_loosening,
        )
        .await
    }

    async fn change(
        &self,
        active: &mut Active,
        store: &Store,
        before: Vec<StoredException>,
        target: Target<'_>,
        dry_run: bool,
        accepted: bool,
    ) -> Outcome<Plan> {
        let config = Config::parse(target.yaml)?;
        let after = with_active(&before, &target.exceptions);
        let mut loose = loosened(&active.config, &config);
        for item in after.iter().filter(|item| item.is_active()) {
            let known = before.iter().find(|old| old.id == item.id);
            match known.filter(|old| old.is_active()) {
                Some(old) if old.expires >= item.expires => {}
                Some(_) => loose.push(format!("exception {} lasts longer", item.id)),
                None => loose.push(format!("exception {} is active again", item.id)),
            }
        }
        let mut plan = Plan {
            diff: diff(
                &document(&active.yaml, &before),
                &document(target.yaml, &after),
            ),
            loosened: loose,
            ..Plan::default()
        };
        let on_disk = Config::read(&self.path)?;
        if on_disk != active.yaml && on_disk != target.yaml {
            return Err(Refusal::Invalid(format!(
                "{} has changes that were not loaded, and they would be overwritten. Run `rakitra-waf \
                 reload` or revert the file first",
                self.path.display()
            )));
        }
        if dry_run || plan.diff.is_empty() {
            return Ok(plan);
        }
        if !plan.loosened.is_empty() && !accepted {
            return Err(Refusal::NeedsConsent(format!(
                "this change weakens protection and must be accepted:\n- {}",
                plan.loosened.join("\n- ")
            )));
        }

        plan.warnings = self.activate(&config, &after).await?;
        let saved = async {
            if on_disk != target.yaml {
                write(&self.path, target.yaml).map_err(|error| {
                    Refusal::Unavailable(format!(
                        "cannot write {} ({error}), so the configuration was not changed. Edit the \
                         file yourself, then run `rakitra-waf reload`",
                        self.path.display()
                    ))
                })?;
            }
            let commit = store.commit(&target.exceptions, target.actor, target.note, target.yaml);
            Ok(commit.await?)
        };
        match saved.await {
            Ok(version) => plan.version = Some(version),
            Err(error) => {
                self.restore(active, &before).await;
                return Err(error);
            }
        }
        tracing::info!(actor = target.actor, note = target.note, version = plan.version,
            loosened = ?plan.loosened, "configuration changed");
        plan.applied = true;
        *active = Active {
            yaml: target.yaml.to_owned(),
            config,
        };
        Ok(plan)
    }

    /// Goes back to what was active before a change that failed halfway.
    async fn restore(&self, active: &Active, exceptions: &[StoredException]) {
        if Config::read(&self.path).is_ok_and(|text| text != active.yaml)
            && let Err(error) = write(&self.path, &active.yaml)
        {
            tracing::error!(%error, "the configuration file was not restored");
        }
        if let Err(error) = self.activate(&active.config, exceptions).await {
            tracing::error!(%error, "the previous configuration was not restored");
        }
    }

    pub async fn versions(&self) -> Outcome<Vec<Version>> {
        let versions = self.store()?.versions(100).await?;
        Ok(versions.iter().map(describe_version).collect())
    }

    pub async fn version(&self, id: i64) -> Outcome<VersionDetail> {
        let version = self.stored_version(id).await?;
        let all = self.store()?.exceptions().await?;
        let then: Vec<_> = with_active(&all, &version.exceptions);
        Ok(VersionDetail {
            version: describe_version(&version),
            exceptions: then
                .iter()
                .filter(|item| item.revoked.is_none())
                .map(line)
                .collect(),
            yaml: version.yaml,
        })
    }

    async fn stored_version(&self, id: i64) -> Outcome<StoredVersion> {
        self.store()?
            .version(id)
            .await?
            .ok_or_else(|| Refusal::NotFound(format!("there is no version {id}")))
    }

    // Events

    async fn event_filter(&self, query: &EventQuery, apps: &[String]) -> Outcome<EventFilter> {
        let blocked = match query.action.as_deref() {
            None => None,
            Some("blocked") => Some(true),
            Some("flagged") => Some(false),
            Some(other) => {
                return Err(Refusal::Invalid(format!(
                    "action \"{other}\": use blocked or flagged"
                )));
            }
        };
        let country = query.country.as_ref().map(|code| code.to_ascii_uppercase());
        if let Some(code) = &country
            && (code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()))
        {
            return Err(Refusal::Invalid(format!(
                "country \"{code}\": write two letters, for example ID"
            )));
        }
        let category = match &query.category {
            Some(category) => Some(self.rules_of(category).await?),
            None => None,
        };
        Ok(EventFilter {
            apps: apps.to_vec(),
            rule: query.rule.clone(),
            category,
            client: query.client.clone(),
            country,
            blocked,
            incident: query
                .incident
                .as_ref()
                .map(|id| id.trim().to_ascii_uppercase()),
            since: query.since_hours.map_or(0, hours_ago),
            after: query.after,
            limit: query.limit.unwrap_or(50).clamp(1, 1000),
        })
    }

    /// Of these applications, or of all when `apps` is empty. The one in the query is not used.
    pub async fn events(&self, query: &EventQuery, apps: &[String]) -> Outcome<Vec<Event>> {
        let filter = self.event_filter(query, apps).await?;
        let events = self.store()?.events(&filter).await?;
        Ok(events.into_iter().map(describe_event).collect())
    }

    /// Everything that matches now. Events that come later are left out, so that it ends.
    pub(crate) async fn event_pages(
        &self,
        query: &EventQuery,
        apps: &[String],
    ) -> Outcome<EventPages> {
        let mut filter = self.event_filter(query, apps).await?;
        filter.limit = 1;
        let newest = self.store()?.events(&filter).await?;
        let last = newest.first().map_or(0, |event| event.id);
        filter.after = Some(0);
        filter.limit = 500;
        Ok(EventPages { filter, last })
    }

    /// The next part, the oldest first. Empty at the end.
    pub(crate) async fn next_events(&self, pages: &mut EventPages) -> Outcome<Vec<Event>> {
        let mut events = self.store()?.events(&pages.filter).await?;
        events.retain(|event| event.id <= pages.last);
        if let Some(event) = events.last() {
            pages.filter.after = Some(event.id);
        }
        Ok(events.into_iter().map(describe_event).collect())
    }

    pub(crate) async fn audit_entries(&self, filter: &AuditFilter) -> Outcome<Vec<AuditEntry>> {
        let entries = self.store()?.audit(filter).await?;
        Ok(entries.into_iter().map(describe_audit).collect())
    }

    pub(crate) async fn stored_event(&self, code: &str) -> Outcome<store::Event> {
        let code = code.trim().to_ascii_uppercase();
        self.store()?
            .event(&code)
            .await?
            .ok_or_else(|| Refusal::NotFound(format!("there is no event {code}")))
    }

    pub async fn event_app(&self, code: &str) -> Outcome<String> {
        Ok(self.stored_event(code).await?.app)
    }

    /// Explains an event (EZ-04). Only administrators may see this.
    pub async fn event(&self, code: &str) -> Outcome<EventDetail> {
        let event = self.stored_event(code).await?;
        let recording = self.store()?.recording_of(event.id).await?;
        let config = self.active.lock().await.config.clone();
        let request = recording.as_ref().map(|recording| RecordedRequest {
            method: recording.method.clone(),
            target: show(&recording.request.target),
            headers: recording
                .request
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), show(value)))
                .collect(),
            body: recording.request.body.as_deref().map(show),
        });
        let (hits, app) = (event.hits.clone(), event.app.clone());
        let reasons = tokio::task::spawn_blocking(move || {
            let snapshot = Snapshot::compile(&config)?;
            let policy = snapshot
                .apps
                .iter()
                .find(|item| item.config.name == app)
                .map(|item| &item.policy);
            Ok::<_, ConfigError>(
                hits.iter()
                    .map(|(rule, location)| {
                        let evidence = policy.zip(recording.as_ref()).and_then(|(policy, item)| {
                            replay::evidence(policy, item, rule, location)
                        });
                        explain(&config, rule, location, evidence)
                    })
                    .collect(),
            )
        })
        .await
        .map_err(|error| Refusal::Unavailable(error.to_string()))??;
        Ok(EventDetail {
            event: describe_event(event),
            reasons,
            request,
        })
    }

    pub async fn judge(&self, code: &str, judgement: &Judgement, actor: &str) -> Outcome<Done> {
        let event = self.stored_event(code).await?;
        if event.hits.is_empty() {
            return Err(Refusal::Invalid("this event did not match any rule".into()));
        }
        let message = match judgement.verdict.as_str() {
            "attack" => "This group is marked as an attack.",
            "mistake" => "This group was added to the false positive list.",
            other => {
                return Err(Refusal::Invalid(format!("unknown verdict \"{other}\"")));
            }
        };
        self.store()?
            .judge(&event, &judgement.verdict, actor)
            .await?;
        Ok(Done {
            message: message.into(),
        })
    }

    /// Groups of events that may be mistakes (EZ-06). Nothing is ever accepted automatically.
    pub async fn false_positives(&self) -> Outcome<Vec<FalsePositive>> {
        let suspicious = self.suspicious().await?;
        Ok(suspicious
            .into_iter()
            .map(|(group, why)| FalsePositive {
                app: group.key.app,
                method: group.key.method,
                path: group.key.place,
                rule: group.key.rule,
                location: group.key.location,
                events: group.count,
                clients: group.clients,
                first: group.first,
                last: group.last,
                example: group.example,
                why,
            })
            .collect())
    }

    async fn suspicious(&self) -> Outcome<Vec<(Group, String)>> {
        let store = self.store()?;
        let exceptions = store.exceptions().await?;
        let covered = |key: &GroupKey| {
            exceptions.iter().any(|item| {
                let path_fits = match item.path.strip_suffix('*') {
                    Some(start) => key.place.starts_with(start),
                    None => item.path == key.place,
                };
                item.is_active()
                    && item.app == key.app
                    && path_fits
                    && (item.methods.is_empty() || item.methods.contains(&key.method))
                    && item.rules.contains(&key.rule)
                    && item
                        .location
                        .as_ref()
                        .is_none_or(|place| *place == key.location)
            })
        };
        let mut groups: Vec<_> = store
            .groups(now() - RECENT)
            .await?
            .into_iter()
            .filter(|group| !covered(&group.key) && !group.key.rule.starts_with("access-"))
            .filter_map(|group| {
                let why = match group.verdict.as_deref() {
                    Some("attack") => return None,
                    Some(_) => "reported by a user".to_owned(),
                    None if group.clients >= SUSPICIOUS_CLIENTS
                        && group.harmless_clients * 100 >= group.clients * 80 =>
                    {
                        format!(
                            "{} of {} IPs never triggered any other rule",
                            group.harmless_clients, group.clients
                        )
                    }
                    None => return None,
                };
                Some((group, why))
            })
            .collect();
        // What people reported comes first.
        groups.sort_by_key(|(group, _)| (group.verdict.is_none(), u64::MAX - group.clients));
        Ok(groups)
    }

    // Exceptions

    pub async fn exceptions(&self) -> Outcome<Vec<Exception>> {
        let all = self.store()?.exceptions().await?;
        Ok(all.iter().map(describe_exception).collect())
    }

    /// Adds an exception, or only shows its effect on the recorded requests.
    pub async fn add_exception(&self, new: &NewException, actor: &str) -> Outcome<ExceptionPlan> {
        let store = self.store()?;
        let event = match &new.event {
            Some(code) => Some(self.stored_event(code).await?),
            None => None,
        };
        let config = self.active.lock().await.config.clone();
        let (draft, mut warnings) = draft(new, actor, event.as_ref(), &config)?;
        let candidate = draft
            .compile()
            .ok_or_else(|| Refusal::Invalid("unknown location, e.g. query:id".into()))?;
        let mut additions = store.additions().await?;
        let before = Snapshot::compile_with(&config, &additions)?;
        additions.exceptions.push(AppException {
            exception: rakitra_engine::Exception {
                id: 0,
                ..candidate.exception
            },
            ..candidate
        });
        let impact = self
            .compare(Comparison {
                before,
                after: Snapshot::compile_with(&config, &additions)?,
                apps: vec![draft.app.clone()],
                since: now() - RECENT,
                limit: 20_000,
            })
            .await?;
        if impact.allowed_attacks > 0 {
            warnings.push(format!(
                "{} requests marked as attacks would also get through",
                impact.allowed_attacks
            ));
        }
        if new.dry_run {
            return Ok(ExceptionPlan {
                exception: describe_exception(&draft),
                impact,
                warnings,
            });
        }

        let active = self.active.lock().await;
        if active.config.rules.len() != config.rules.len() || !has_app(&active.config, &draft.app) {
            return Err(Refusal::Invalid(
                "the configuration just changed, run this command again".into(),
            ));
        }
        let id = store.add_exception(&draft).await?;
        let mut target = running(&store.exceptions().await?);
        target.push((id, draft.expires));
        let note = format!("added exception {id}: {}", draft.reason);
        warnings.extend(self.set_exceptions(&active, target, actor, &note).await?);
        Ok(ExceptionPlan {
            exception: describe_exception(&StoredException { id, ..draft }),
            impact,
            warnings,
        })
    }

    pub async fn extend_exception(&self, id: i64, to: &Extension, actor: &str) -> Outcome<Done> {
        let expires = expiry(to.expires_hours)?;
        let active = self.active.lock().await;
        let mut target = self.running_with(id).await?;
        for item in &mut target {
            if item.0 == id {
                item.1 = expires;
            }
        }
        let note = format!("changed the expiry of exception {id}");
        self.set_exceptions(&active, target, actor, &note).await?;
        Ok(Done {
            message: format!("Exception {id} is valid until {}.", date(expires)),
        })
    }

    pub async fn revoke_exception(&self, id: i64, actor: &str) -> Outcome<Done> {
        let active = self.active.lock().await;
        let mut target = self.running_with(id).await?;
        target.retain(|(item, _)| *item != id);
        let note = format!("revoked exception {id}");
        self.set_exceptions(&active, target, actor, &note).await?;
        Ok(Done {
            message: format!("Exception {id} revoked."),
        })
    }

    async fn running_with(&self, id: i64) -> Outcome<Vec<(i64, i64)>> {
        let target = running(&self.store()?.exceptions().await?);
        if target.iter().any(|(item, _)| *item == id) {
            Ok(target)
        } else {
            Err(Refusal::NotFound(format!(
                "there is no active exception with number {id}"
            )))
        }
    }

    async fn set_exceptions(
        &self,
        active: &Active,
        target: Vec<(i64, i64)>,
        actor: &str,
        note: &str,
    ) -> Outcome<Vec<String>> {
        let store = self.store()?;
        let before = store.exceptions().await?;
        let after = with_active(&before, &target);
        let warnings = self.activate(&active.config, &after).await?;
        if let Err(error) = store.commit(&target, actor, note, &active.yaml).await {
            self.restore(active, &before).await;
            return Err(error.into());
        }
        tracing::info!(actor, note, "exceptions changed");
        Ok(warnings)
    }

    // Replay and advice

    /// With recorded requests of these applications, or of all when `apps` is empty.
    pub async fn replay(&self, request: &ReplayRequest, apps: &[String]) -> Outcome<Replay> {
        let active = self.active.lock().await.config.clone();
        let mut config = match &request.yaml {
            Some(yaml) => Config::parse(yaml)?,
            None => active.clone(),
        };
        if let Some(value) = &request.settings {
            let new = apps::settings(value)?;
            if request.app.as_ref() != Some(&new.name) {
                return Err(Refusal::Invalid(
                    "app and the name in settings must match".into(),
                ));
            }
            config = config.with_app(&new.name, Some(&new))?;
        }
        if let Some(value) = &request.rule {
            let new = rules::settings(value)?;
            config = config.with_rule(&new.id, Some(&new))?;
        }
        if let Some(app) = &request.app
            && !has_app(&active, app)
        {
            return Err(Refusal::NotFound(format!(
                "there is no application \"{app}\""
            )));
        }
        if request.enforce {
            enforce(&mut config);
        }
        let mut additions = self.store()?.additions().await?;
        crate::load_feeds(&active, &mut additions);
        let comparison = Comparison {
            before: Snapshot::compile_with(&active, &additions)?,
            after: Snapshot::compile_with(&config, &additions)?,
            apps: apps.to_vec(),
            since: hours_ago(request.since_hours.unwrap_or(24)),
            limit: u64::from(request.limit.unwrap_or(50_000)),
        };
        let mut report = self.compare_as(comparison, request.id.as_deref()).await?;
        report.sample_percent = active.storage.recording.sample_percent;
        Ok(report)
    }

    /// Only for those who know the id, because others may not see that application.
    pub fn replay_progress(&self, id: &str) -> ReplayProgress {
        let running = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = running.as_ref().filter(|(running, _)| running == id);
        mine.map(|(_, progress)| progress.clone())
            .unwrap_or_default()
    }

    async fn compare(&self, comparison: Comparison) -> Outcome<Replay> {
        self.compare_as(comparison, None).await
    }

    /// Stops when nobody waits for the result any longer.
    async fn compare_as(&self, comparison: Comparison, id: Option<&str>) -> Outcome<Replay> {
        let store = self.store()?;
        let _only = self.replays.try_acquire().map_err(|_| {
            Refusal::Unavailable("another replay is running, try again shortly".into())
        })?;
        let _shown = Shown(&self.progress);
        let progress = |progress| {
            if let Some(id) = id {
                let mut shown = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
                *shown = Some((id.into(), progress));
            }
        };
        Ok(replay::run(store, comparison, progress).await?)
    }

    /// Which rules that only record could block (EZ-09). It only advises (BR-01).
    pub async fn readiness(&self) -> Outcome<Vec<Readiness>> {
        let trials = self.trials().await?.into_iter();
        Ok(trials.map(|(item, _)| item).collect())
    }

    /// The same, with the time since which each rule is what it is now.
    pub(crate) async fn trials(&self) -> Outcome<Vec<(Readiness, i64)>> {
        let store = self.store()?;
        let config = self.active.lock().await.config.clone();
        let suspicious = self.suspicious().await?;
        let versions: Vec<_> = store
            .versions(100)
            .await?
            .into_iter()
            .map(|version| (version.time, Config::parse(&version.yaml).ok()))
            .collect();
        let mut list = Vec::new();
        for app in &config.apps {
            let rules = config.rules.iter().filter(|rule| {
                rule.action != RuleAction::Allow
                    && (rule.apps.is_empty() || rule.apps.contains(&app.name))
                    && app.mode.min(rule.mode) == ModeName::Detect
            });
            for rule in rules {
                let since = unchanged_since(rule, &versions).max(now() - 30 * DAY);
                let (traffic, days) = store.traffic(&app.name, since).await?;
                let events = store.hits_of(&app.name, &rule.id, since).await?;
                let open = suspicious
                    .iter()
                    .filter(|(group, _)| group.key.app == app.name && group.key.rule == rule.id)
                    .count();
                let (state, why) = if open > 0 {
                    (
                        "review",
                        format!("possible false positive groups: {open}, review them first"),
                    )
                } else if days < READY_DAYS || traffic.requests < READY_REQUESTS {
                    (
                        "waiting",
                        format!(
                            "needs more data: {days} of {READY_DAYS} days and {} of \
                             {READY_REQUESTS} requests",
                            traffic.requests.min(READY_REQUESTS)
                        ),
                    )
                } else {
                    (
                        "ready",
                        format!("{days} days without a suspected false positive"),
                    )
                };
                let item = Readiness {
                    app: app.name.clone(),
                    rule: rule.id.clone(),
                    name: rule.name.clone(),
                    state: state.into(),
                    why,
                    days,
                    requests: traffic.requests,
                    events,
                };
                list.push((item, since));
            }
        }
        Ok(list)
    }

    /// Looks for ways around the protection (EZ-01). It changes nothing.
    pub async fn doctor(&self) -> Vec<Finding> {
        let config = self.active.lock().await.config.clone();
        doctor::examine(
            &config,
            &self.path,
            &self.plane.apps(),
            self.store.get(),
            self.recorder.dropped(),
            self.vpn.error(),
            self.look_at_dns(&config).await,
        )
        .await
    }
}

/// What a change leads to.
struct Target<'a> {
    yaml: &'a str,
    /// Exceptions that will be active, and until when.
    exceptions: Vec<(i64, i64)>,
    note: &'a str,
    actor: &'a str,
}

fn node_names(cluster: &Option<rakitra_rules::ClusterConfig>) -> Vec<String> {
    cluster
        .as_ref()
        .map(|cluster| cluster.nodes.clone())
        .unwrap_or_default()
}

fn has_app(config: &Config, name: &str) -> bool {
    config.apps.iter().any(|app| app.name == name)
}

/// Active exceptions, and until when.
fn running(all: &[StoredException]) -> Vec<(i64, i64)> {
    all.iter()
        .filter(|item| item.is_active())
        .map(|item| (item.id, item.expires))
        .collect()
}

/// The exceptions as they would be if only `target` were active.
fn with_active(all: &[StoredException], target: &[(i64, i64)]) -> Vec<StoredException> {
    let time = now();
    all.iter()
        .cloned()
        .map(|mut item| {
            match target.iter().find(|(id, _)| *id == item.id) {
                Some((_, expires)) => {
                    item.revoked = None;
                    item.expires = *expires;
                }
                None => item.revoked = item.revoked.or(Some(time)),
            }
            item
        })
        .collect()
}

/// Turns everything that only records into something that blocks.
fn enforce(config: &mut Config) {
    let raise = |mode: &mut ModeName| {
        if *mode == ModeName::Detect {
            *mode = ModeName::Block;
        }
    };
    for app in &mut config.apps {
        raise(&mut app.mode);
    }
    for rule in &mut config.rules {
        if rule.action != RuleAction::Allow {
            raise(&mut rule.mode);
        }
    }
}

/// When the rule became what it is now, as far as the history tells.
fn unchanged_since(rule: &RuleConfig, versions: &[(i64, Option<Config>)]) -> i64 {
    let content =
        |rule: &RuleConfig| format!("{:?} {:?} {:?}", rule.detector, rule.when, rule.upload);
    let wanted = content(rule);
    versions
        .iter()
        .take_while(|(_, config)| {
            config.as_ref().is_some_and(|config| {
                config.rules.iter().any(|item| {
                    item.id == rule.id && item.mode != ModeName::Off && content(item) == wanted
                })
            })
        })
        .last()
        .map_or_else(now, |(time, _)| *time)
}

fn expiry(hours: u32) -> Outcome<i64> {
    if (1..=MAX_EXCEPTION_HOURS).contains(&hours) {
        Ok(now() + i64::from(hours) * HOUR)
    } else {
        Err(Refusal::Invalid(
            "an expiry is required, from 1 hour to 365 days".into(),
        ))
    }
}

/// Completes and checks a new exception. Every exception has a scope, an owner, a reason and an
/// end (BR-02).
fn draft(
    new: &NewException,
    owner: &str,
    event: Option<&store::Event>,
    config: &Config,
) -> Outcome<(StoredException, Vec<String>)> {
    let invalid = |text: String| Err(Refusal::Invalid(text));
    let mut warnings = Vec::new();
    let Some(app) = new.app.clone().or(event.map(|event| event.app.clone())) else {
        return invalid("give an application, or an event ID".into());
    };
    if !has_app(config, &app) {
        return invalid(format!("there is no application \"{app}\""));
    }
    let reason = new.reason.trim();
    if reason.is_empty() {
        return invalid("a reason is required".into());
    }

    let mut hits: Vec<(String, String)> = event.map(|event| event.hits.clone()).unwrap_or_default();
    if !new.rules.is_empty() {
        hits.retain(|(rule, _)| new.rules.contains(rule));
    }
    let known: HashSet<_> = config.rules.iter().map(|rule| rule.id.as_str()).collect();
    let mut rules = new.rules.clone();
    if rules.is_empty() {
        rules = hits.iter().map(|(rule, _)| rule.clone()).collect();
    }
    rules.sort();
    rules.dedup();
    if rules.is_empty() {
        return invalid("name the rules, or give the ID of an event that matched rules".into());
    }
    for rule in &rules {
        let built_in = ["access-", "rate:", "login:", "bot:"];
        if rule == "limit" || built_in.iter().any(|start| rule.starts_with(start)) {
            return invalid(format!(
                "\"{rule}\" is not a rule. Change the limits, access, rate_limits, or login_protection section of the configuration"
            ));
        }
        let set = rule.split_once(':').map_or(rule.as_str(), |(set, _)| set);
        let other = config.rule_sets.iter().any(|item| item.id == set)
            || ["graphql", "grpc", "openapi"].contains(&rule.as_str())
            || rule.starts_with("threat-");
        if !known.contains(rule.as_str()) && !other {
            return invalid(format!("there is no rule \"{rule}\""));
        }
    }

    let location = if new.whole_request {
        None
    } else if let Some(location) = &new.location {
        Some(location.clone())
    } else {
        let mut places: Vec<_> = hits.iter().map(|(_, place)| place.clone()).collect();
        places.sort();
        places.dedup();
        match &places[..] {
            [place] if place.starts_with("response") => None,
            [place] => Some(place.clone()),
            [] => return invalid("name the location, e.g. query:id".into()),
            _ => {
                return invalid(format!(
                    "this event matched in several places: {}. Choose one location and the rules \
                     that matched there",
                    places.join(", ")
                ));
            }
        }
    };
    if let Some(location) = &location
        && rakitra_engine::Location::parse(location).is_none()
    {
        return invalid(format!(
            "location \"{location}\" cannot be used because it does not point to a single value. Turn \
             the rules off for the whole request on this path if you really need to"
        ));
    }

    let path = match (&new.path, event) {
        (Some(path), _) => path.clone(),
        // A path that differs between requests, or that was masked, needs a pattern.
        (None, Some(event)) if event.path.contains(rakitra_engine::MASKED) => event.place.clone(),
        (None, Some(event)) => event.path.clone(),
        (None, None) => return invalid("give a path, e.g. /checkout".into()),
    };
    let fixed = path.strip_suffix('*').unwrap_or(&path);
    if !path.starts_with('/') || fixed.contains(['*', '?', '%', '\\']) {
        return invalid(format!(
            "path \"{path}\": start it with /, * is only allowed at the end"
        ));
    }
    if path == "/*" {
        if location.is_none() {
            return invalid(
                "an exception for the whole application is refused, narrow the path".into(),
            );
        }
        warnings.push("broad scope: applies to every path".into());
    }
    if location.is_none() {
        warnings.push("broad scope: the rules are off for the whole request on this path".into());
    }

    let methods = match (&new.methods, event) {
        (Some(methods), _) => methods.clone(),
        (None, Some(event)) => vec![event.method.clone()],
        (None, None) => Vec::new(),
    };
    let upper = |method: &String| {
        !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase())
    };
    if !methods.iter().all(upper) {
        return invalid("write the method in capital letters, e.g. POST".into());
    }
    let draft = StoredException {
        id: 0,
        app,
        path,
        methods,
        rules,
        location,
        owner: owner.into(),
        reason: reason.into(),
        event: event.map(|event| event.code.clone()),
        created: now(),
        expires: expiry(new.expires_hours)?,
        revoked: None,
        used: 0,
        last_used: None,
    };
    Ok((draft, warnings))
}

fn explain(
    config: &Config,
    rule: &str,
    location: &str,
    evidence: Option<rakitra_engine::Evidence>,
) -> Reason {
    let found = config.rules.iter().find(|item| item.id == rule);
    let place = place_name(location);
    let text = match (rule, found.and_then(|rule| rule.detector)) {
        ("limit", _) => format!("The request exceeded the {place} limit."),
        (rule, _) if rule.starts_with("rate:") => "Too many requests in a short time.".into(),
        ("access-allow", _) => "The IP is not on the allow list.".into(),
        ("access-deny", _) => "The IP is on the deny list.".into(),
        ("access-country", _) => "This country is not allowed.".into(),
        ("access-asn", _) => "This network (ASN) is refused.".into(),
        ("graphql", _) => "The GraphQL query exceeded the application's limits.".into(),
        ("grpc", _) => "This gRPC method is not in the descriptor.".into(),
        ("openapi", _) => format!("{place} does not match the API schema."),
        (rule, _) if rule.starts_with("threat-") => "The IP is on a threat list.".into(),
        (rule, _)
            if rule.contains(':') && !rule.starts_with("login:") && !rule.starts_with("bot:") =>
        {
            format!("{place} matched a rule from a rule set.")
        }
        (_, Some(detector)) => format!("{place} {}.", detector.finding()),
        (_, None) if found.is_some() => format!("{place} matched a custom rule."),
        (_, None) => format!("{place} matched a rule that has been deleted."),
    };
    let (mut before, mut matched, mut after) = Default::default();
    if let Some(evidence) = evidence {
        let value = &evidence.value;
        let from = evidence.start.saturating_sub(CONTEXT);
        let to = (evidence.end + CONTEXT).min(value.len());
        before = show(&value[from..evidence.start]);
        after = show(&value[evidence.end..to]);
        // The end of a long match says less than its beginning.
        let end = evidence.end.min(evidence.start + 4 * CONTEXT);
        matched = show(&value[evidence.start..end]);
    }
    Reason {
        rule: rule.into(),
        name: found.map(|rule| rule.name.clone()),
        location: location.into(),
        text,
        before,
        matched,
        after,
    }
}

/// `query:id` as words.
fn place_name(location: &str) -> String {
    let (source, name) = location.split_once(':').unwrap_or((location, ""));
    match source {
        "path" => "Path".into(),
        "query" => format!("Parameter \"{name}\""),
        "header" => format!("Header \"{name}\""),
        "cookie" => format!("Cookie \"{name}\""),
        "body" if name.is_empty() => "Body".into(),
        "body" => format!("Body \"{name}\""),
        "filename" => "File name".into(),
        "file" => "File".into(),
        "response" => "Response".into(),
        _ if name.is_empty() => "Request".into(),
        _ => format!("\"{name}\""),
    }
}

/// Text that is safe to show in a terminal and on a page.
fn show(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .chars()
        .flat_map(|c| {
            let hidden = c.is_control() && !matches!(c, '\n' | '\t');
            let escaped = hidden.then(|| c.escape_default());
            let plain = (!hidden).then_some(c);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect()
}

fn describe_audit(entry: Audit) -> AuditEntry {
    AuditEntry {
        number: entry.id,
        time: entry.time,
        actor: entry.actor,
        interface: entry.interface,
        action: entry.action,
        object: entry.object,
        address: entry.address,
        result: entry.result,
        detail: entry.detail,
    }
}

/// Where an export is.
pub(crate) struct EventPages {
    filter: EventFilter,
    /// Number of the newest event when it started.
    last: i64,
}

fn describe_event(event: store::Event) -> Event {
    Event {
        id: event.code,
        number: event.id,
        time: event.time,
        app: event.app,
        action: if event.blocked { "blocked" } else { "flagged" }.into(),
        status: event.status,
        client: event.client,
        country: event.country,
        asn: event.asn,
        method: event.method,
        path: event.path,
        score: event.score,
        threshold: event.threshold,
        rules: event
            .hits
            .into_iter()
            .map(|(rule, location)| Hit { rule, location })
            .collect(),
        error: event.error,
        incident: event.incident,
    }
}

fn describe_exception(item: &StoredException) -> Exception {
    let state = if item.revoked.is_some() {
        "revoked"
    } else if item.is_active() {
        "active"
    } else {
        "expired"
    };
    Exception {
        id: item.id,
        app: item.app.clone(),
        path: item.path.clone(),
        methods: item.methods.clone(),
        rules: item.rules.clone(),
        location: item.location.clone(),
        owner: item.owner.clone(),
        reason: item.reason.clone(),
        event: item.event.clone(),
        created: item.created,
        expires: item.expires,
        state: state.into(),
        used: item.used,
        last_used: item.last_used,
    }
}

fn describe_version(version: &StoredVersion) -> Version {
    Version {
        id: version.id,
        time: version.time,
        actor: version.actor.clone(),
        note: version.note.clone(),
    }
}

/// An exception in one line, for diffs.
fn line(item: &StoredException) -> String {
    format!(
        "exception {}: {} {} {} rules {} in {}, until {}",
        item.id,
        item.app,
        if item.methods.is_empty() {
            "all methods".into()
        } else {
            item.methods.join(",")
        },
        item.path,
        item.rules.join(","),
        item.location.as_deref().unwrap_or("whole request"),
        date(item.expires),
    )
}

/// The configuration with its exceptions, as one text.
fn document(yaml: &str, exceptions: &[StoredException]) -> String {
    let mut text = yaml.to_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    for item in exceptions.iter().filter(|item| item.is_active()) {
        text.push_str(&line(item));
        text.push('\n');
    }
    text
}

pub(crate) fn diff(old: &str, new: &str) -> String {
    similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .header("active", "new")
        .to_string()
}

fn hours_ago(hours: u32) -> i64 {
    now() - i64::from(hours) * HOUR
}

/// `2026-12-27 02:14 UTC`
pub(crate) fn date(time: i64) -> String {
    let (year, month, day) = rakitra_client::civil_date(time);
    let minutes = time.rem_euclid(DAY) / 60_000;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}

/// When the limits for each day start again.
pub(crate) fn next_day() -> String {
    let now = now();
    date(now - now.rem_euclid(DAY) + DAY)
}

/// Replaces a file completely or not at all.
fn write(path: &Path, text: &str) -> std::io::Result<()> {
    // A symbolic link stays one.
    let path = fs::canonicalize(path)?;
    let permissions = fs::metadata(&path)?.permissions();
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = File::create(&temporary)?;
        file.set_permissions(permissions)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, &path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
