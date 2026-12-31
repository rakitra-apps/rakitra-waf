// SPDX-License-Identifier: AGPL-3.0-only
//! What can be done now, for the question "What should I do first?" (EZ-13).
//!
//! We make this list from our own data. A model only chooses from it, puts it in order, and says
//! why, so it cannot send someone to something that does not exist.

use rakitra_client::{AdviceStep, AdviceTask, App, FalsePositive, Finding, Readiness};

use crate::access::Scope;

pub(super) const FINDING: &str = "open_finding";
pub(super) const APP: &str = "open_app";
pub(super) const MISTAKES: &str = "open_mistakes";
pub(super) const READINESS: &str = "open_readiness";

/// Applications that are named in a title. The others are counted.
const NAMED: usize = 2;

/// What was looked up for the person who asks, only from applications that they may see.
#[derive(Debug, Clone, Default)]
pub(super) struct Seen {
    pub apps: Vec<App>,
    pub findings: Vec<Finding>,
    pub mistakes: Vec<FalsePositive>,
    pub readiness: Vec<Readiness>,
}

/// How long something can wait. The order counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    Now,
    Soon,
    Later,
}

impl Rank {
    pub fn words(self) -> &'static str {
        match self {
            Self::Now => "fix now",
            Self::Soon => "soon",
            Self::Later => "can wait",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Task {
    pub step: &'static str,
    pub rank: Rank,
    /// Without names, so that it can be sent.
    pub action: &'static str,
    /// How many mistakes or rules it is about.
    pub count: Option<usize>,
    /// None when it is about the whole server.
    pub apps: Vec<String>,
    /// The title in the security check.
    pub finding: Option<String>,
    /// For people, with real names.
    pub title: String,
    /// Used when the model gives no reason that can be checked.
    pub why: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Tasks {
    /// The most urgent first.
    pub list: Vec<Task>,
    /// Things to fix now that this person may see, but not change.
    pub for_others: usize,
}

/// Titles of `doctor.rs`: what to do, and the word before the application.
const ACTIONS: [(&str, &str, &str); 33] = [
    (
        "The panel is open without TLS outside of the VPN",
        "Close the panel outside of the VPN",
        "for",
    ),
    (
        "The panel cannot be opened in the VPN",
        "Turn on the VPN for this panel",
        "for",
    ),
    (
        "The DNS provider cannot be used",
        "Repair the connection to the DNS provider",
        "for",
    ),
    (
        "New addresses of Cloudflare are not trusted yet",
        "Trust the new addresses of Cloudflare",
        "for",
    ),
    (
        "A domain does not lead to this server",
        "Let every domain lead to this server",
        "for",
    ),
    (
        "A DNS record shows the address of this server",
        "Hide the address of this server",
        "for",
    ),
    ("DNS could not be checked", "Check DNS again", "for"),
    (
        "The upstream uses a public address",
        "Close the direct way",
        "to",
    ),
    (
        "The upstream is also open to the network",
        "Close the open port",
        "of",
    ),
    (
        "The domain points straight at the upstream",
        "Point the domain to this server",
        "for",
    ),
    (
        "Client IP headers can be forged",
        "Trust fewer proxies",
        "for",
    ),
    (
        "There seems to be a proxy that is not trusted yet",
        "Add the addresses of your CDN or proxy",
        "for",
    ),
    ("No HTTPS", "Turn on HTTPS", "for"),
    (
        "HTTP is not redirected to HTTPS",
        "Send visitors to HTTPS",
        "for",
    ),
    (
        "HSTS is not enabled",
        "Let browsers remember to use HTTPS",
        "for",
    ),
    ("Certificate", "Repair the certificate", "of"),
    (
        "The upstream certificate is not verified",
        "Verify the certificate of the application itself",
        "for",
    ),
    ("Protection is off", "Turn on protection", "for"),
    ("Attacks are only recorded", "Start to block attacks", "for"),
    (
        "Requests pass when inspection fails",
        "Stop requests that cannot be checked",
        "to",
    ),
    (
        "No attack detectors are active",
        "Add rules that look for attacks",
        "for",
    ),
    (
        "Exceptions expiring soon",
        "Look at the exceptions that end soon",
        "of",
    ),
    (
        "The panel has no certificate from Let's Encrypt yet",
        "Get the certificate of this panel from Let's Encrypt",
        "for",
    ),
    (
        "The remote access certificate is about to expire",
        "Renew the certificate of this panel",
        "for",
    ),
    (
        "The remote access certificate does not match",
        "Replace the certificate of this panel",
        "for",
    ),
    (
        "The remote access certificate cannot be used",
        "Repair the certificate of this panel",
        "for",
    ),
    (
        "The panel sign-in page is open to every address",
        "Limit who can open the sign-in page of this panel",
        "for",
    ),
    (
        "Storage is not available",
        "Repair the storage of events",
        "for",
    ),
    (
        "Storage has problems",
        "Look at the disk and the log of this server",
        "for",
    ),
    (
        "Some events were not stored",
        "Find out why events were lost",
        "for",
    ),
    (
        "Other users can change the configuration file",
        "Protect the configuration file",
        "for",
    ),
    (
        "Every user can read the panel's private key",
        "Protect the private key of this panel",
        "for",
    ),
    (
        "Every user can read a private key",
        "Protect the private key",
        "of",
    ),
];

/// Our own words next to a task.
fn warning(finding: &str, apps: &[String], mistakes: &[FalsePositive]) -> Option<String> {
    match finding {
        "The panel sign-in page is open to every address" => Some(
            "Put your own IP on the list first. Otherwise you cannot open this panel anymore."
                .into(),
        ),
        "Attacks are only recorded" => {
            let open = mistakes.iter().filter(|item| apps.contains(&item.app));
            let count = open.count();
            (count > 0).then(|| {
                format!(
                    "Real visitors may be blocked. Look at the {} first.",
                    counted(count, "possible mistake", "possible mistakes")
                )
            })
        }
        _ => None,
    }
}

fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// `shop`, `shop and blog`, `shop, blog, and 2 more`
fn listed(apps: &[String]) -> String {
    match apps {
        [] => String::new(),
        [one] => one.clone(),
        [one, two] => format!("{one} and {two}"),
        many => format!(
            "{}, and {} more",
            many[..NAMED].join(", "),
            many.len() - NAMED
        ),
    }
}

/// What someone must be allowed to do for it.
fn scope(step: &str, finding: Option<&str>) -> Scope {
    match (step, finding) {
        (FINDING, Some("Protection is off" | "Attacks are only recorded")) => Scope::AppsMode,
        (FINDING, Some("Exceptions expiring soon")) => Scope::ExceptionsWrite,
        (MISTAKES, _) => Scope::EventsWrite,
        // Whoever runs the application has to look at it. Seeing it is enough.
        (APP, _) => Scope::AppsRead,
        _ => Scope::ConfigWrite,
    }
}

/// The same for a stored step.
pub(super) fn scope_of(step: &str, task: &AdviceTask) -> Scope {
    scope(step, task.finding.as_deref())
}

impl Tasks {
    pub fn new(seen: &Seen, may: impl Fn(Scope) -> bool) -> Self {
        let mut all = down(&seen.apps);
        all.extend(findings(seen));
        all.extend(mistakes(&seen.mistakes));
        all.extend(readiness(&seen.readiness));
        all.sort_by_key(|task| task.rank);
        let (list, others): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|task| may(scope(task.step, task.finding.as_deref())));
        let urgent = others.iter().filter(|task| task.rank == Rank::Now);
        Self {
            for_others: urgent.count(),
            list,
        }
    }

    /// Whether this can still be done. It is about several applications as long as one is left.
    pub fn has(&self, step: &str, task: &AdviceTask) -> bool {
        self.list.iter().any(|other| {
            other.step == step
                && other.finding == task.finding
                && (task.apps.is_empty() && other.apps.is_empty()
                    || task.apps.iter().any(|app| other.apps.contains(app)))
        })
    }

    /// The same when nothing new came up. Numbers of events do not count, they always change.
    pub fn fingerprint(&self) -> String {
        let tasks = self.list.iter().map(|task| {
            let finding = task.finding.as_deref().unwrap_or_default();
            format!(
                "{:?}\n{}\n{finding}\n{}",
                task.rank,
                task.step,
                task.apps.join(",")
            )
        });
        let tasks: Vec<_> = tasks.collect();
        format!("{}\n\n{}", tasks.join("\n\n"), self.for_others)
    }
}

impl Task {
    /// As it is shown.
    pub fn advice(&self, why: String, facts: Vec<u32>) -> AdviceStep {
        AdviceStep {
            step: self.step.into(),
            why,
            warning: self.warning.clone(),
            task: Some(AdviceTask {
                title: self.title.clone(),
                apps: self.apps.clone(),
                finding: self.finding.clone(),
                facts,
                done: false,
            }),
        }
    }
}

/// Applications without a server that answers.
fn down(apps: &[App]) -> Vec<Task> {
    let down = apps.iter().filter(|app| {
        !app.upstreams.is_empty() && app.upstreams.iter().all(|server| !server.healthy)
    });
    let tasks = down.map(|app| Task {
        step: APP,
        rank: Rank::Now,
        action: "Find out why the application does not answer",
        count: None,
        apps: vec![app.name.clone()],
        finding: None,
        title: format!("Find out why {} does not answer", app.name),
        why: "None of its servers answers, so visitors only see an error.".into(),
        warning: None,
    });
    tasks.collect()
}

/// The same finding in several applications is one task.
fn findings(seen: &Seen) -> Vec<Task> {
    let mut tasks: Vec<Task> = Vec::new();
    for item in &seen.findings {
        let rank = match item.level.as_str() {
            "critical" => Rank::Now,
            "medium" => Rank::Soon,
            "info" => Rank::Later,
            _ => continue,
        };
        let same = tasks
            .iter_mut()
            .find(|task| task.rank == rank && task.finding.as_ref() == Some(&item.title));
        if let Some(task) = same {
            let new = item.app.iter().filter(|app| !task.apps.contains(app));
            let new: Vec<_> = new.cloned().collect();
            task.apps.extend(new);
            continue;
        }
        tasks.push(Task {
            step: FINDING,
            rank,
            action: "Look at something that the security check found",
            count: None,
            apps: item.app.iter().cloned().collect(),
            finding: Some(item.title.clone()),
            title: String::new(),
            why: item.impact.clone(),
            warning: None,
        });
    }
    for task in &mut tasks {
        let finding = task.finding.as_deref().unwrap_or_default();
        let known = ACTIONS.iter().find(|(title, ..)| *title == finding);
        let (action, word) =
            known.map_or((None, "for"), |(_, action, word)| (Some(*action), *word));
        let place = match listed(&task.apps) {
            apps if apps.is_empty() => apps,
            apps => format!(" {word} {apps}"),
        };
        task.title = match action {
            Some(action) => format!("{action}{place}"),
            None => format!("Look at \"{finding}\"{place}"),
        };
        task.action = action.unwrap_or(task.action);
        task.warning = warning(finding, &task.apps, &seen.mistakes);
    }
    tasks
}

fn mistakes(list: &[FalsePositive]) -> Vec<Task> {
    let tasks = by_app(list.iter().map(|item| (item.app.as_str(), item)));
    let tasks = tasks.into_iter().map(|(app, items)| {
        let events: u64 = items.iter().map(|item| item.events).sum();
        let requests = usize::try_from(events).unwrap_or(usize::MAX);
        Task {
            step: MISTAKES,
            rank: Rank::Soon,
            action: "Look at possible mistakes, where real visitors may be stopped",
            count: Some(items.len()),
            title: format!(
                "Look at {} in {app}",
                counted(items.len(), "possible mistake", "possible mistakes")
            ),
            apps: vec![app],
            finding: None,
            why: format!(
                "{} of ordinary visitors may have been taken for attacks.",
                counted(requests, "request", "requests")
            ),
            warning: None,
        }
    });
    tasks.collect()
}

fn readiness(list: &[Readiness]) -> Vec<Task> {
    let ready = list.iter().filter(|item| item.state == "ready");
    let tasks = by_app(ready.map(|item| (item.app.as_str(), item)));
    let tasks = tasks.into_iter().map(|(app, items)| Task {
        step: READINESS,
        rank: Rank::Later,
        action: "Let rules that only record start to block",
        count: Some(items.len()),
        title: format!(
            "Let {} start to block in {app}",
            counted(items.len(), "rule", "rules")
        ),
        apps: vec![app],
        finding: None,
        why: "They only record attacks, and no real visitor was found among them.".into(),
        warning: None,
    });
    tasks.collect()
}

/// In the order in which the applications come up.
fn by_app<'a, T>(items: impl Iterator<Item = (&'a str, T)>) -> Vec<(String, Vec<T>)> {
    let mut groups: Vec<(String, Vec<T>)> = Vec::new();
    for (app, item) in items {
        match groups.iter_mut().find(|(name, _)| name == app) {
            Some((_, group)) => group.push(item),
            None => groups.push((app.into(), vec![item])),
        }
    }
    groups
}
