// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use rakitra_client::{LiveTraffic, Pulse};
use rakitra_engine::{Action, Client, Limits, Masker, Request, Verdict};
use rakitra_proxy::{Finished, Observation, Observer};
use rakitra_rules::{Config, StorageConfig};
use tokio::sync::{OnceCell, mpsc, watch};

use super::audience::Seen;
use super::feed::{Feed, Rules};
use super::statistics::Pulses;
use super::{Breakdown, NewEntry, NewEvent, Store, StoreError, Tally, Traffic, Used, now};
use crate::alerts::Alerts;
use crate::syslog::Syslog;

/// Entries that wait to be written. More are dropped, because requests must not wait (NF-04).
const QUEUE: usize = 4096;
const QUEUE_BYTES: usize = 32 * 1024 * 1024;
const BATCH: usize = 256;
const FLUSH: Duration = Duration::from_secs(1);
/// Who visits is written less often, because it has many names.
const AUDIENCE: Duration = Duration::from_secs(10);
const CLEAN: Duration = Duration::from_secs(60);
/// Entries after which the size is checked, even when a minute has not passed.
const CLEAN_ENTRIES: usize = 20_000;

/// Receives what the proxy sees, and writes it to the database later.
pub struct Recorder {
    settings: ArcSwap<Settings>,
    queue: mpsc::Sender<Waiting>,
    /// Taken by [`Recorder::run`].
    waiting: Mutex<Option<mpsc::Receiver<Waiting>>>,
    waiting_bytes: Arc<AtomicUsize>,
    counts: Mutex<Counts>,
    pulses: Mutex<Pulses>,
    /// Whether `feed` wants anything, to find out without waiting for it.
    watching: AtomicBool,
    feed: Mutex<Feed>,
    audience: Mutex<HashMap<String, Breakdown>>,
    /// Everything since the start, for metrics. A second behind, so that requests do not have to
    /// count twice.
    totals: Mutex<BTreeMap<String, Total>>,
    requests: AtomicU64,
    dropped: AtomicU64,
    pub(crate) syslog: Syslog,
    pub(crate) alerts: Alerts,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Total {
    pub tally: Tally,
    /// How often each rule matched.
    pub matches: BTreeMap<String, u64>,
}

struct Settings {
    storage: StorageConfig,
    /// How long conversations with the AI chat are kept.
    chat_days: u32,
    masker: Masker,
    rules: Rules,
}

#[derive(Default)]
struct Counts {
    traffic: HashMap<String, Traffic>,
    finished: HashMap<String, Tally>,
    /// By application and rule.
    matches: HashMap<String, HashMap<String, u64>>,
    used: Used,
}

/// A copy of a request as it was received. It only exists in memory.
struct Copy {
    path: Vec<u8>,
    query: Option<Vec<u8>>,
    headers: Vec<(String, Vec<u8>)>,
    body: Option<Vec<u8>>,
    limits: Limits,
}

struct Waiting {
    entry: NewEntry,
    copy: Copy,
    record: bool,
    bytes: usize,
}

impl Recorder {
    pub fn new(config: &Config) -> Self {
        let (queue, waiting) = mpsc::channel(QUEUE);
        let mut feed = Feed::default();
        feed.configure(config);
        Self {
            settings: ArcSwap::from_pointee(Settings::new(config)),
            queue,
            waiting: Mutex::new(Some(waiting)),
            waiting_bytes: Arc::default(),
            counts: Mutex::default(),
            pulses: Mutex::default(),
            watching: AtomicBool::new(config.live_traffic.enabled),
            feed: Mutex::new(feed),
            audience: Mutex::default(),
            totals: Mutex::default(),
            requests: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            syslog: Syslog::new(config.syslog.clone()),
            alerts: Alerts::new(&config.notifications),
        }
    }

    pub(crate) fn configure(&self, config: &Config) {
        self.settings.store(Arc::new(Settings::new(config)));
        let mut feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        feed.configure(config);
        drop(feed);
        let watching = config.live_traffic.enabled;
        self.watching.store(watching, Ordering::Relaxed);
        self.syslog.configure(config.syslog.as_ref());
        self.alerts.configure(&config.notifications);
    }

    /// Entries that could not be stored since the start.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn totals(&self) -> BTreeMap<String, Total> {
        let totals = self.totals.lock().unwrap_or_else(PoisonError::into_inner);
        totals.clone()
    }

    /// Requests that were blocked since the start, by application.
    pub(crate) fn blocked(&self) -> BTreeMap<String, u64> {
        let totals = self.totals.lock().unwrap_or_else(PoisonError::into_inner);
        let counts = totals.iter();
        counts
            .map(|(app, total)| (app.clone(), total.tally.blocked))
            .collect()
    }

    fn add_totals(&self, counts: &Counts) {
        let mut totals = self.totals.lock().unwrap_or_else(PoisonError::into_inner);
        for (app, tally) in &counts.finished {
            totals.entry(app.clone()).or_default().tally.merge(tally);
        }
        for (app, matches) in &counts.matches {
            let total = totals.entry(app.clone()).or_default();
            for (rule, count) in matches {
                *total.matches.entry(rule.clone()).or_default() += count;
            }
        }
    }

    /// What happened in each second from `from` until before `to`. Times are in seconds.
    pub(crate) fn pulses(&self, from: i64, to: i64, chosen: impl Fn(&str) -> bool) -> Vec<Pulse> {
        let pulses = self.pulses.lock().unwrap_or_else(PoisonError::into_inner);
        pulses.read(from, to, chosen)
    }

    /// The last requests, or those after `after`.
    pub(crate) fn traffic(&self, after: Option<i64>, chosen: impl Fn(&str) -> bool) -> LiveTraffic {
        let feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        let found = feed.read(after, chosen);
        drop(feed);
        let settings = self.settings.load();
        found.describe(&settings.masker, &settings.rules)
    }

    /// Handles what was seen until `shutdown` becomes true. Without a database, only syslog,
    /// notifications and metrics get it.
    pub(crate) async fn run(&self, later: &OnceCell<Store>, mut shutdown: watch::Receiver<bool>) {
        let taken = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut waiting) = taken else { return };
        let mut cleaned = tokio::time::Instant::now();
        let mut written = CLEAN_ENTRIES;
        let mut counted = tokio::time::Instant::now();
        loop {
            let mut batch = Vec::new();
            let stop = tokio::select! {
                // Finds the counters to write even when no entries arrive.
                () = async {
                    let first = waiting.recv_many(&mut batch, BATCH);
                    let _ = tokio::time::timeout(FLUSH, first).await;
                } => false,
                _ = shutdown.wait_for(|stop| *stop) => true,
            };
            if stop {
                while let Ok(entry) = waiting.try_recv() {
                    batch.push(entry);
                }
            }
            written += batch.len();
            let store = later.get();
            let mut audience = HashMap::new();
            if stop || counted.elapsed() >= AUDIENCE {
                let mut seen = self.audience.lock().unwrap_or_else(PoisonError::into_inner);
                audience = std::mem::take(&mut *seen);
                counted = tokio::time::Instant::now();
            }
            if let Err(error) = self.write(store, batch, audience).await {
                tracing::error!(%error, "events were not stored");
            }
            if stop {
                return;
            }
            let Some(store) = store else { continue };
            if written >= CLEAN_ENTRIES || cleaned.elapsed() >= CLEAN {
                let storage = self.settings.load().storage.clone();
                if let Err(error) = store.clean(&storage).await {
                    tracing::error!(%error, "old entries were not deleted");
                }
                let days = i64::from(self.settings.load().chat_days);
                if let Err(error) = store.clean_chats(super::now() - days * super::DAY).await {
                    tracing::error!(%error, "old conversations were not deleted");
                }
                cleaned = tokio::time::Instant::now();
                written = 0;
            }
        }
    }

    async fn write(
        &self,
        store: Option<&Store>,
        batch: Vec<Waiting>,
        audience: HashMap<String, Breakdown>,
    ) -> Result<(), StoreError> {
        let counts =
            std::mem::take(&mut *self.counts.lock().unwrap_or_else(PoisonError::into_inner));
        self.add_totals(&counts);
        // There is no use without traffic.
        if batch.is_empty()
            && counts.traffic.is_empty()
            && counts.finished.is_empty()
            && audience.is_empty()
        {
            return Ok(());
        }
        let count = batch.len();
        let bytes: usize = batch.iter().map(|waiting| waiting.bytes).sum();
        let settings = self.settings.load_full();
        // Masking reads whole requests, which is too much work for a network thread.
        let masked = tokio::task::spawn_blocking(move || {
            batch
                .into_iter()
                .map(|waiting| waiting.mask(&settings.masker))
                .collect()
        })
        .await;
        self.waiting_bytes.fetch_sub(bytes, Ordering::Relaxed);
        let masked = masked.unwrap_or_else(|error| {
            tracing::error!(%error, "events were not masked, so they are not stored");
            Vec::new()
        });
        for entry in &masked {
            self.syslog.event(entry);
            self.alerts.event(entry);
        }
        let result = match store {
            Some(store) => {
                let Counts {
                    traffic,
                    finished,
                    used,
                    ..
                } = counts;
                store.add(masked, traffic, finished, audience, used).await
            }
            // That it is missing was already reported.
            None => Ok(()),
        };
        if result.is_err() || store.is_none() {
            self.dropped
                .fetch_add(u64::try_from(count).unwrap_or(0), Ordering::Relaxed);
        }
        result
    }

    fn count(&self, observation: &Observation<'_>) {
        let nothing = Verdict {
            action: Action::Allow,
            score: 0,
            hits: Vec::new(),
            excepted: Vec::new(),
            entry: None,
        };
        let verdict = observation.result.as_ref().unwrap_or(&nothing);
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if !counts.traffic.contains_key(observation.app) {
            counts
                .traffic
                .insert(observation.app.to_owned(), Traffic::default());
        }
        if let Some(traffic) = counts.traffic.get_mut(observation.app) {
            traffic.requests += u64::from(!observation.is_response);
            traffic.blocked += u64::from(observation.refused.is_some());
            traffic.flagged += u64::from(observation.id.is_some() && observation.refused.is_none());
        }
        if !verdict.hits.is_empty() {
            let matches = counts.matches.entry(observation.app.to_owned());
            let matches = matches.or_default();
            for hit in &verdict.hits {
                match matches.get_mut(&*hit.rule_id) {
                    Some(count) => *count += 1,
                    None => drop(matches.insert(hit.rule_id.to_string(), 1)),
                }
            }
        }
        for id in &verdict.excepted {
            *counts.used.exceptions.entry(*id).or_default() += 1;
        }
        if let Some(id) = verdict.entry {
            *counts.used.access.entry(id).or_default() += 1;
        }
    }

    /// Spreads the sample evenly, but not in a pattern that regular traffic could fall into.
    fn is_sampled(&self, percent: u32) -> bool {
        let number = self.requests.fetch_add(1, Ordering::Relaxed);
        let mixed = (number ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (mixed ^ (mixed >> 31)) % 100 < u64::from(percent)
    }
}

impl Observer for Recorder {
    fn observe(&self, observation: &Observation<'_>) {
        self.count(observation);
        let settings = self.settings.load();
        let recording = &settings.storage.recording;
        let sampled = !observation.is_response && self.is_sampled(recording.sample_percent);
        let record = recording.enabled && (observation.id.is_some() || sampled);
        if !record && observation.id.is_none() {
            return;
        }
        let waiting = Waiting::new(observation, record, recording.body_bytes);
        let bytes = waiting.bytes;
        let before = self.waiting_bytes.fetch_add(bytes, Ordering::Relaxed);
        if before + bytes > QUEUE_BYTES || self.queue.try_send(waiting).is_err() {
            self.waiting_bytes.fetch_sub(bytes, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn finish(&self, finished: &Finished<'_>) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if !counts.finished.contains_key(finished.app) {
            let app = finished.app.to_owned();
            counts.finished.insert(app, Tally::default());
        }
        if let Some(tally) = counts.finished.get_mut(finished.app) {
            tally.add(finished);
        }
        drop(counts);
        let mut pulses = self.pulses.lock().unwrap_or_else(PoisonError::into_inner);
        pulses.add(now(), finished);
        drop(pulses);
        if self.watching.load(Ordering::Relaxed) {
            let mut feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
            feed.add(now(), finished);
        }
        let seen = Seen::new(finished);
        let mut audience = self.audience.lock().unwrap_or_else(PoisonError::into_inner);
        if !audience.contains_key(finished.app) {
            audience.insert(finished.app.to_owned(), Breakdown::default());
        }
        if let Some(breakdown) = audience.get_mut(finished.app) {
            breakdown.add(seen);
        }
    }
}

impl Settings {
    fn new(config: &Config) -> Self {
        Self {
            storage: config.storage.clone(),
            chat_days: config.advisor.chat.keep_days,
            masker: Masker::new(&config.logging.mask),
            rules: Rules::new(config),
        }
    }
}

impl Waiting {
    fn new(observation: &Observation<'_>, record: bool, body_bytes: usize) -> Self {
        let request = observation.request;
        let fits = !request.body_too_large && request.body.len() <= body_bytes;
        let copy = Copy {
            path: request.path.to_vec(),
            query: request.query.map(<[u8]>::to_vec),
            headers: request
                .headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
                .collect(),
            body: fits.then(|| request.body.to_vec()),
            limits: *observation.limits,
        };
        let headers = copy.headers.iter();
        let bytes = copy.path.len()
            + copy.query.as_ref().map_or(0, Vec::len)
            + copy.body.as_ref().map_or(0, Vec::len)
            + headers
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>();
        let event = observation.id.map(|code| {
            let (score, hits, error) = match observation.result {
                Ok(verdict) => {
                    let hits = verdict.hits.iter();
                    let hits = hits.map(|hit| (hit.rule_id.clone(), hit.location.to_string()));
                    (verdict.score, hits.collect(), None)
                }
                Err(error) => (0, Vec::new(), Some(error.to_string())),
            };
            NewEvent {
                code: code.to_owned(),
                blocked: observation.refused.is_some(),
                status: observation.refused,
                score,
                threshold: observation.threshold,
                hits,
                error,
            }
        });
        let client: &Client<'_> = &request.client;
        Self {
            entry: NewEntry {
                time: now(),
                app: observation.app.to_owned(),
                client: client.ip.map(|ip| ip.to_canonical().to_string()),
                country: client.country.map(str::to_owned),
                asn: client.asn,
                method: request.method.to_owned(),
                path: String::new(),
                event,
                request: None,
            },
            copy,
            record,
            bytes,
        }
    }

    fn mask(self, masker: &Masker) -> NewEntry {
        let Self {
            mut entry,
            copy,
            record,
            ..
        } = self;
        let headers: Vec<_> = copy
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        let recorded = masker.record(
            &Request {
                method: &entry.method,
                path: &copy.path,
                query: copy.query.as_deref(),
                headers: &headers,
                body: copy.body.as_deref().unwrap_or_default(),
                body_too_large: copy.body.is_none(),
                ..Request::default()
            },
            &copy.limits,
        );
        let path = recorded.target.split(|byte| *byte == b'?').next();
        entry.path = path.unwrap_or_default().escape_ascii().to_string();
        entry.request = record.then_some(recorded);
        entry
    }
}
