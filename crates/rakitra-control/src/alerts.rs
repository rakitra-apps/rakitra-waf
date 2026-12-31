// SPDX-License-Identifier: AGPL-3.0-only
//! Notices what people should know about, and tells them (OP-10).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use rakitra_client::{Alert, App, ChannelStatus};
use rakitra_rules::NotificationsConfig;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::time::sleep;

use crate::outgoing::{self, hostname};
use crate::store::{DAY, NewEntry, now};

pub(crate) const CHANNELS: [&str; 3] = ["telegram", "discord", "webhook"];
/// How often everything is looked at.
const LOOK: Duration = Duration::from_secs(5);
/// Alerts that the panel can show. They are not stored.
const RECENT: usize = 100;
/// Messages that wait to be sent.
const QUEUE: usize = 64;
/// Pauses before a message is sent again.
const RETRIES: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(30),
];
/// Lines in one message.
const LINES: usize = 10;

const MINUTE: i64 = 60 * 1000;
/// What is usual is the average of this many minutes.
const USUAL: i64 = 60 * MINUTE;
/// A spike has at least this many blocked requests in a minute...
const SPIKE: u64 = 50;
/// ...and this many times more than usual.
const TIMES: u64 = 5;
/// Automatic certificates are renewed long before.
const CERTIFICATE_DAYS: i32 = 14;

pub(crate) struct Alerts {
    config: ArcSwap<NotificationsConfig>,
    queue: mpsc::Sender<Vec<Alert>>,
    /// Taken by [`Alerts::run`].
    waiting: Mutex<Option<mpsc::Receiver<Vec<Alert>>>>,
    recent: Mutex<VecDeque<Alert>>,
    channels: Mutex<HashMap<&'static str, ChannelStatus>>,
    /// Blocked requests that nobody was told about yet, by application.
    blocks: Mutex<HashMap<String, Blocks>>,
    dropped: AtomicU64,
}

struct Blocks {
    count: u64,
    last: String,
}

impl Alerts {
    pub fn new(config: &NotificationsConfig) -> Self {
        let (queue, waiting) = mpsc::channel(QUEUE);
        Self {
            config: ArcSwap::from_pointee(config.clone()),
            queue,
            waiting: Mutex::new(Some(waiting)),
            recent: Mutex::default(),
            channels: Mutex::default(),
            blocks: Mutex::default(),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn configure(&self, config: &NotificationsConfig) {
        let old = self.config.swap(config.clone().into());
        let mut channels = self.channels();
        // What went wrong before says nothing about other settings.
        for name in CHANNELS {
            if Channel::find(&old, name) != Channel::find(config, name) {
                channels.remove(name);
            }
        }
    }

    fn channels(&self) -> std::sync::MutexGuard<'_, HashMap<&'static str, ChannelStatus>> {
        self.channels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn status(&self, channel: &str) -> ChannelStatus {
        self.channels().get(channel).cloned().unwrap_or_default()
    }

    /// The newest first.
    pub fn recent(&self) -> Vec<Alert> {
        let recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        recent.iter().rev().cloned().collect()
    }

    /// Messages that were not sent because too many were waiting.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// A masked entry.
    pub fn event(&self, entry: &NewEntry) {
        let Some(event) = entry.event.as_ref().filter(|event| event.blocked) else {
            return;
        };
        if !self.config.load().every_block {
            return;
        }
        let path: String = entry.path.chars().take(200).collect();
        let client = entry.client.as_deref().unwrap_or("unknown address");
        let last = format!("{} {} {path} from {client}", event.code, entry.method);
        let mut blocks = self.blocks.lock().unwrap_or_else(PoisonError::into_inner);
        let found = blocks.entry(entry.app.clone()).or_insert(Blocks {
            count: 0,
            last: String::new(),
        });
        found.count += 1;
        found.last = last;
    }

    /// Looks at the applications, and sends messages, until `shutdown` becomes true.
    pub async fn run(
        &self,
        apps: impl Fn() -> Vec<App>,
        blocked: impl Fn() -> BTreeMap<String, u64>,
        shutdown: watch::Receiver<bool>,
    ) {
        let taken = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut waiting) = taken else { return };
        let look = async {
            let mut watch = Watch::default();
            loop {
                let config = self.config.load_full();
                let found = {
                    let mut blocks = self.blocks.lock().unwrap_or_else(PoisonError::into_inner);
                    watch.look(now(), &config, &apps(), &blocked(), &mut blocks)
                };
                if !found.is_empty() {
                    self.tell(found);
                }
                sleep(LOOK).await;
            }
        };
        let send = async {
            while let Some(alerts) = waiting.recv().await {
                let config = self.config.load_full();
                let sending = CHANNELS
                    .into_iter()
                    .filter_map(|name| Channel::find(&config, name))
                    .map(|channel| self.deliver(channel, &alerts));
                futures_util::future::join_all(sending).await;
            }
        };
        tokio::select! {
            () = look => {}
            () = send => {}
            () = crate::stopped(shutdown) => {}
        }
    }

    /// Whether people want to hear about certificates.
    pub fn certificates(&self) -> bool {
        self.config.load().certificates
    }

    /// Something that is not about one application.
    pub fn notice(&self, kind: &str, text: String) {
        self.tell(vec![Alert {
            time: now(),
            kind: kind.into(),
            app: None,
            text,
        }]);
    }

    fn tell(&self, found: Vec<Alert>) {
        for alert in &found {
            tracing::warn!(
                kind = alert.kind,
                app = alert.app,
                text = alert.text,
                "alert"
            );
        }
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        recent.extend(found.iter().cloned());
        let extra = recent.len().saturating_sub(RECENT);
        recent.drain(..extra);
        drop(recent);
        let config = self.config.load();
        let anyone = CHANNELS
            .iter()
            .any(|name| Channel::find(&config, name).is_some());
        if anyone && self.queue.try_send(found).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn deliver(&self, channel: Channel<'_>, alerts: &[Alert]) {
        let mut pauses = RETRIES.iter();
        loop {
            let result = channel.send(alerts, false).await;
            let again = matches!(&result, Err(Failed { again: true, .. }));
            self.note(channel.name(), result.map_err(|failed| failed.reason));
            match pauses.next() {
                Some(pause) if again => sleep(*pause).await,
                _ => return,
            }
        }
    }

    fn note(&self, channel: &'static str, result: Result<(), String>) {
        let mut channels = self.channels();
        let status = channels.entry(channel).or_default();
        match result {
            Ok(()) => {
                status.last_sent = Some(now());
                status.error = None;
            }
            Err(error) => {
                tracing::warn!(channel, error, "notification not sent");
                status.error = Some(error);
            }
        }
    }

    /// Sends a message right away, and tells whether that worked.
    pub async fn test(&self, channel: &str) -> Result<(), String> {
        let config = self.config.load_full();
        let channel = Channel::find(&config, channel).ok_or("this channel is not set up")?;
        let alert = Alert {
            time: now(),
            kind: "test".into(),
            app: None,
            text: "Test message. Notifications will arrive here.".into(),
        };
        let result = channel.send(&[alert], true).await;
        let result = result.map_err(|failed| failed.reason);
        self.note(channel.name(), result.clone());
        result
    }
}

// Channels

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel<'a> {
    Telegram(&'a rakitra_rules::TelegramConfig),
    Discord(&'a rakitra_rules::AddressConfig),
    Webhook(&'a rakitra_rules::AddressConfig),
}

struct Failed {
    reason: String,
    /// Whether it may work later.
    again: bool,
}

impl<'a> Channel<'a> {
    fn find(config: &'a NotificationsConfig, name: &str) -> Option<Self> {
        match name {
            "telegram" => config.telegram.as_ref().map(Self::Telegram),
            "discord" => config.discord.as_ref().map(Self::Discord),
            "webhook" => config.webhook.as_ref().map(Self::Webhook),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Telegram(_) => "telegram",
            Self::Discord(_) => "discord",
            Self::Webhook(_) => "webhook",
        }
    }

    async fn send(self, alerts: &[Alert], test: bool) -> Result<(), Failed> {
        let file = match self {
            Self::Telegram(settings) => &settings.token_file,
            Self::Discord(settings) | Self::Webhook(settings) => &settings.url_file,
        };
        let secret = crate::secrets::read(file).await;
        let secret = secret.map_err(|reason| Failed {
            reason,
            again: false,
        })?;
        let host = hostname();
        let (url, body) = match self {
            Self::Telegram(settings) => {
                let api = settings.api.trim_end_matches('/');
                let url = format!("{api}/bot{secret}/sendMessage");
                (url, telegram(&settings.chat_id, &message(&host, alerts)))
            }
            Self::Discord(_) => (secret, discord(&message(&host, alerts))),
            Self::Webhook(_) => (secret, webhook(&host, alerts, test)),
        };
        let sent = outgoing::post(&url, body.to_string().into_bytes()).await;
        let (status, answer) = sent.map_err(|reason| Failed {
            reason,
            again: true,
        })?;
        if status.is_success() {
            return Ok(());
        }
        // Not for a webhook: it could be the answer of a server that nobody should read this way.
        let field = match self {
            Self::Telegram(_) => "description",
            Self::Discord(_) => "message",
            Self::Webhook(_) => "",
        };
        let answer: Value = serde_json::from_slice(&answer).unwrap_or_default();
        let why = answer[field].as_str().unwrap_or_default();
        let why: String = why.chars().filter(|c| !c.is_control()).take(200).collect();
        let why = match secret_of(&url) {
            "" => why,
            secret => why.replace(secret, "•••"),
        };
        let why = if why.is_empty() {
            String::new()
        } else {
            format!(": {why}")
        };
        Err(Failed {
            reason: format!("refused with HTTP {}{why}", status.as_u16()),
            again: status.is_server_error() || status.as_u16() == 429,
        })
    }
}

/// The last part of an address, in case an answer repeats it.
fn secret_of(url: &str) -> &str {
    let url = url.trim_end_matches("/sendMessage");
    let last = url.rsplit('/').next().unwrap_or_default();
    last.trim_start_matches("bot")
}

/// What people read.
fn message(host: &str, alerts: &[Alert]) -> String {
    let mut text = format!("Rakitra WAF ({host})");
    for alert in alerts.iter().take(LINES) {
        text.push_str(&format!("\n• {}", alert.text));
    }
    if alerts.len() > LINES {
        text.push_str(&format!("\nand {} more", alerts.len() - LINES));
    }
    text
}

fn telegram(chat: &str, text: &str) -> Value {
    // Without `parse_mode`, so that nothing in the text has a special meaning.
    json!({
        "chat_id": chat,
        "text": text.chars().take(4000).collect::<String>(),
        "link_preview_options": { "is_disabled": true },
    })
}

fn discord(text: &str) -> Value {
    // Visitors choose paths. Nobody is mentioned, and there is no markup in a code block.
    let text: String = text.replace('`', "'").chars().take(1900).collect();
    json!({
        "content": format!("```\n{text}\n```"),
        "allowed_mentions": { "parse": [] },
    })
}

fn webhook(host: &str, alerts: &[Alert], test: bool) -> Value {
    json!({
        "source": "rakitra-waf",
        "server": host,
        "test": test,
        // Other services, such as Slack, show this field.
        "text": message(host, alerts),
        "alerts": alerts,
    })
}

// What to tell

/// Something that people were told about.
#[derive(Debug, Default)]
struct Topic {
    /// It is still like that.
    active: bool,
    told: Option<i64>,
}

impl Topic {
    fn may_tell(&self, time: i64, pause: i64) -> bool {
        self.told.is_none_or(|told| time - told >= pause)
    }
}

/// Remembers what was seen before.
#[derive(Debug, Default)]
struct Watch {
    /// By kind, application and what else it is about.
    topics: HashMap<(&'static str, String, String), Topic>,
    /// How many requests were blocked since the start, at different times.
    blocked: HashMap<String, VecDeque<(i64, u64)>>,
}

impl Watch {
    fn look(
        &mut self,
        time: i64,
        config: &NotificationsConfig,
        apps: &[App],
        blocked: &BTreeMap<String, u64>,
        blocks: &mut HashMap<String, Blocks>,
    ) -> Vec<Alert> {
        let pause = i64::from(config.pause_minutes) * MINUTE;
        let mut found = Vec::new();
        let mut tell = |kind: &str, app: &str, text: String| {
            found.push(Alert {
                time,
                kind: kind.into(),
                app: Some(app.into()),
                text,
            });
        };
        for app in apps {
            if config.upstreams {
                self.upstreams(time, pause, app, &mut tell);
            }
            if config.certificates {
                self.certificate(time, pause, app, &mut tell);
            }
        }
        for App { name: app, .. } in apps {
            // Also while it is off, and before the first one, to know what is usual.
            let spike = self.spike(time, app, blocked.get(app).copied().unwrap_or(0));
            if let Some((now, usual)) = spike.filter(|_| config.block_spikes) {
                let topic = self.topic("spike", app, "");
                if topic.may_tell(time, pause) {
                    topic.told = Some(time);
                    let text = format!(
                        "Block spike in {app}: {now} requests in 1 minute, usually {usual}"
                    );
                    tell("spike", app, text);
                }
            }
        }
        if !config.every_block {
            blocks.clear();
        }
        blocks.retain(|app, waiting| {
            let topic = self.topic("block", app, "");
            if !topic.may_tell(time, pause) {
                return true;
            }
            topic.told = Some(time);
            let text = match waiting.count {
                1 => format!("Blocked in {app}: {}", waiting.last),
                count => format!(
                    "{count} requests blocked in {app}, the last one {}",
                    waiting.last
                ),
            };
            tell("block", app, text);
            false
        });
        self.forget(time, pause, apps);
        found
    }

    fn topic(&mut self, kind: &'static str, app: &str, part: &str) -> &mut Topic {
        self.topics
            .entry((kind, app.to_owned(), part.to_owned()))
            .or_default()
    }

    fn upstreams(
        &mut self,
        time: i64,
        pause: i64,
        app: &App,
        tell: &mut impl FnMut(&str, &str, String),
    ) {
        let name = &app.name;
        let alone = !app.upstreams.iter().any(|upstream| upstream.healthy);
        for upstream in &app.upstreams {
            let address = &upstream.address;
            let topic = self.topic("upstream", name, address);
            match (upstream.healthy, topic.active) {
                (false, false) if topic.may_tell(time, pause) => {
                    topic.active = true;
                    topic.told = Some(time);
                    let effect = if alone {
                        ". There is no other upstream, so visitors get an error"
                    } else {
                        ""
                    };
                    let text = format!("Upstream {address} of {name} is down{effect}");
                    tell("upstream", name, text);
                }
                (true, true) => {
                    topic.active = false;
                    let text = format!("Upstream {address} of {name} recovered");
                    tell("recovered", name, text);
                }
                _ => {}
            }
        }
    }

    fn certificate(
        &mut self,
        time: i64,
        pause: i64,
        app: &App,
        tell: &mut impl FnMut(&str, &str, String),
    ) {
        let name = &app.name;
        let Some(certificate) = &app.certificate else {
            return;
        };
        let why = match &certificate.error {
            Some(error) => format!(": {}", error.chars().take(200).collect::<String>()),
            None => String::new(),
        };
        let text = match certificate.days_left {
            Some(..0) => format!("The certificate of {name} has expired{why}"),
            Some(days @ ..CERTIFICATE_DAYS) => {
                format!("The certificate of {name} expires in {days} days{why}")
            }
            None if !why.is_empty() => {
                format!("The certificate of {name} cannot be issued yet{why}")
            }
            Some(days) if !why.is_empty() => {
                format!("The certificate of {name} could not be renewed, {days} days left{why}")
            }
            _ => return,
        };
        let topic = self.topic("certificate", name, "");
        // It takes days to become a problem.
        if topic.may_tell(time, pause.max(DAY)) {
            topic.told = Some(time);
            tell("certificate", name, text);
        }
    }

    /// Blocked requests in the last minute, and what is usual, when it is many more.
    fn spike(&mut self, time: i64, app: &str, count: u64) -> Option<(u64, u64)> {
        let seen = self.blocked.entry(app.to_owned()).or_default();
        // The clock may have been set back.
        while seen.back().is_some_and(|(last, _)| *last > time) {
            seen.pop_back();
        }
        seen.push_back((time, count));
        while seen
            .front()
            .is_some_and(|(first, _)| *first < time - USUAL - MINUTE)
        {
            seen.pop_front();
        }
        let (first, oldest) = *seen.front()?;
        let before = seen.iter().rev().find(|(at, _)| *at <= time - MINUTE);
        let (since, start) = before.copied().unwrap_or((first, oldest));
        let recent = count.saturating_sub(start);
        let minutes = u64::try_from((since - first) / MINUTE).unwrap_or(0).max(1);
        let usual = start.saturating_sub(oldest) / minutes;
        (recent >= SPIKE && recent >= usual * TIMES).then_some((recent, usual))
    }

    /// What is gone, or was too long ago to matter.
    fn forget(&mut self, time: i64, pause: i64, apps: &[App]) {
        let exists = |name: &str| apps.iter().any(|app| app.name == name);
        self.blocked.retain(|app, _| exists(app));
        self.topics.retain(|(kind, app, part), topic| {
            let old = topic.may_tell(time, pause.max(DAY));
            let gone = *kind == "upstream"
                && !apps
                    .iter()
                    .filter(|known| known.name == *app)
                    .flat_map(|known| &known.upstreams)
                    .any(|upstream| upstream.address == *part);
            exists(app) && !gone && (topic.active || !old)
        });
    }
}

#[cfg(test)]
mod tests {
    use rakitra_client::{Certificate, Upstream};

    use super::*;

    fn app(healthy: [bool; 2], days_left: Option<i32>) -> App {
        let upstreams = ["10.0.0.1:80", "10.0.0.2:80"].into_iter().zip(healthy);
        App {
            name: "shop".into(),
            domains: Vec::new(),
            mode: "block".into(),
            upstreams: upstreams
                .map(|(address, healthy)| Upstream {
                    address: address.into(),
                    backup: false,
                    healthy,
                    active: 0,
                })
                .collect(),
            requests_per_second: 0.0,
            blocked: 0,
            paused_until: None,
            certificate: Some(Certificate {
                acme: false,
                days_left,
                fingerprint: None,
                error: None,
            }),
        }
    }

    struct Case {
        watch: Watch,
        config: NotificationsConfig,
        blocks: HashMap<String, Blocks>,
    }

    impl Case {
        fn new() -> Self {
            Self {
                watch: Watch::default(),
                config: NotificationsConfig::default(),
                blocks: HashMap::new(),
            }
        }

        /// What is told at a time in seconds.
        fn look(&mut self, seconds: i64, app: &App, blocked: u64) -> Vec<String> {
            // As the recorder does: nothing is there before the first request.
            let blocked = (blocked > 0).then(|| ("shop".to_owned(), blocked));
            let blocked = blocked.into_iter().collect();
            let apps = std::slice::from_ref(app);
            let time = 1_000_000_000_000 + seconds * 1000;
            self.watch
                .look(time, &self.config, apps, &blocked, &mut self.blocks)
                .into_iter()
                .map(|alert| alert.text)
                .collect()
        }
    }

    #[test]
    fn tells_once_when_an_upstream_is_down_and_when_it_is_back() {
        let mut case = Case::new();
        let (up, half) = (app([true; 2], None), app([true, false], None));
        assert!(case.look(0, &up, 0).is_empty());
        assert_eq!(
            case.look(5, &half, 0),
            ["Upstream 10.0.0.2:80 of shop is down"]
        );
        assert!(case.look(10, &half, 0).is_empty());
        assert_eq!(
            case.look(15, &up, 0),
            ["Upstream 10.0.0.2:80 of shop recovered"]
        );
        // It keeps going up and down, which is not told each time.
        assert!(case.look(20, &half, 0).is_empty());
        assert!(case.look(25, &up, 0).is_empty());
        assert_eq!(case.look(20 + 15 * 60, &half, 0).len(), 1);
        let down = case.look(25 + 15 * 60, &app([false; 2], None), 0);
        assert!(down[0].contains("visitors get an error"), "{down:?}");
    }

    #[test]
    fn reminds_of_certificates_once_a_day() {
        let mut case = Case::new();
        assert!(case.look(0, &app([true; 2], Some(14)), 0).is_empty());
        let soon = app([true; 2], Some(13));
        assert_eq!(
            case.look(5, &soon, 0),
            ["The certificate of shop expires in 13 days"]
        );
        assert!(case.look(3600, &soon, 0).is_empty());
        assert_eq!(case.look(5 + 24 * 3600, &soon, 0).len(), 1);
    }

    #[test]
    fn a_spike_is_much_more_than_usual() {
        let mut case = Case::new();
        let app = app([true; 2], None);
        let mut blocked = 0;
        // 30 per minute, for an hour.
        for step in 0..360 {
            blocked += 5;
            assert!(case.look(step * 10, &app, blocked).is_empty());
        }
        // Three times as much is not a spike.
        for step in 360..370 {
            blocked += 15;
            assert!(case.look(step * 10, &app, blocked).is_empty());
        }
        let found = case.look(3700, &app, blocked + 400);
        assert!(found[0].starts_with("Block spike in shop: "), "{found:?}");
        assert!(case.look(3710, &app, blocked + 800).is_empty());
    }

    #[test]
    fn a_new_server_also_notices_a_spike() {
        let mut case = Case::new();
        let app = app([true; 2], None);
        assert!(case.look(0, &app, 0).is_empty());
        assert!(case.look(5, &app, 49).is_empty());
        assert_eq!(case.look(10, &app, 50).len(), 1);

        // All in the same few seconds, after nothing at all.
        let mut case = Case::new();
        assert!(case.look(0, &app, 0).is_empty());
        assert_eq!(case.look(5, &app, 60).len(), 1);
    }

    #[test]
    fn blocked_requests_are_told_together() {
        let mut case = Case::new();
        case.config.every_block = true;
        let app = app([true; 2], None);
        let blocks = |count| {
            let last = "RKT-1 GET / from 203.0.113.9".to_owned();
            HashMap::from([("shop".to_owned(), Blocks { count, last })])
        };
        case.blocks = blocks(1);
        assert_eq!(
            case.look(0, &app, 1),
            ["Blocked in shop: RKT-1 GET / from 203.0.113.9"]
        );
        case.blocks = blocks(7);
        assert!(case.look(60, &app, 8).is_empty());
        let found = case.look(15 * 60, &app, 8);
        assert!(
            found[0].starts_with("7 requests blocked in shop"),
            "{found:?}"
        );
        assert!(case.blocks.is_empty());
    }

    #[test]
    fn visitors_cannot_write_markup() {
        let alert = Alert {
            time: 0,
            kind: "block".into(),
            app: None,
            text: "GET /```@everyone".into(),
        };
        let body = discord(&message("waf-1", &[alert]));
        assert_eq!(
            body["content"],
            "```\nRakitra WAF (waf-1)\n• GET /'''@everyone\n```"
        );
        assert_eq!(body["allowed_mentions"]["parse"], json!([]));
        assert_eq!(secret_of("https://a/bot12:ab/sendMessage"), "12:ab");
    }
}
