// SPDX-License-Identifier: AGPL-3.0-only
//! "What should I do first?" on made-up servers (docs/development/testing.md). `cargo xtask
//! advisor --question next` runs `measure_next` with a real model, which costs money. The other
//! tests need nobody.

use std::collections::{BTreeSet, HashMap};

use rakitra_client::{AdviceStep, App, FalsePositive, Finding, Readiness};
use rakitra_rules::AdvisorProvider;
use serde_json::{Value, json};

use super::measure::{Set, in_parts, real, settings};
use super::pretend::{Pretend, calls};
use super::prompt;
use super::tasks::{APP, FINDING, MISTAKES, READINESS, Seen, Tasks};

const SERVERS: &str = include_str!("servers.txt");
const DOCTOR: &str = include_str!("../doctor.rs");
const NETWORKS: &str = include_str!("../manager/networks.rs");

struct Server {
    name: String,
    seen: Seen,
    /// What comes before what.
    order: Vec<Vec<String>>,
}

fn answering(name: &str, down: bool) -> App {
    serde_json::from_value(json!({
        "name": name, "domains": [], "mode": "block", "requests_per_second": 0.0, "blocked": 12,
        "upstreams": [{ "address": "10.0.0.7:80", "healthy": !down, "backup": false, "active": 0 }],
        "paused_until": null, "certificate": null,
    }))
    .unwrap()
}

fn texts() -> HashMap<&'static str, (&'static str, &'static str)> {
    let lines = SERVERS
        .lines()
        .filter_map(|line| line.strip_prefix("text "));
    let texts = lines.map(|line| {
        let [title, impact, fix] = line.split(" | ").collect::<Vec<_>>().try_into().unwrap();
        (title, (impact, fix))
    });
    texts.collect()
}

/// What is said about the applications has to fit the findings, or no answer could be right.
fn agree(seen: &mut Seen) {
    for app in &mut seen.apps {
        let has = |title: &str| {
            let mut found = seen.findings.iter();
            found.find(|item| item.title == title && item.app.as_ref() == Some(&app.name))
        };
        let days = has("Certificate").map_or(60, |item| match item.level.as_str() {
            "critical" => -3,
            _ => 9,
        });
        app.certificate = has("No HTTPS").is_none().then(|| {
            serde_json::from_value(json!({ "days_left": days, "error": null, "acme": true }))
                .unwrap()
        });
        app.mode = match () {
            () if has("Protection is off").is_some() => "off",
            () if has("Attacks are only recorded").is_some() => "detect",
            () => "block",
        }
        .into();
    }
    for item in &mut seen.findings {
        item.evidence = match (item.title.as_str(), item.level.as_str()) {
            ("Certificate", "critical") => "Certificate has expired".into(),
            ("Certificate", _) => "Certificate expires in 9 days".into(),
            _ => continue,
        };
    }
}

fn servers() -> Vec<Server> {
    let texts = texts();
    let mut servers: Vec<Server> = Vec::new();
    for line in SERVERS.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with("text ") {
            continue;
        }
        let (word, rest) = line.trim_start().split_once(' ').unwrap();
        if !line.starts_with(' ') {
            servers.push(Server {
                name: rest.into(),
                seen: Seen {
                    apps: ["shop", "blog"].map(|name| answering(name, false)).into(),
                    ..Seen::default()
                },
                order: Vec::new(),
            });
            continue;
        }
        let Server { seen, order, .. } = servers.last_mut().unwrap();
        let words: Vec<_> = rest.split(' ').collect();
        match word {
            "found" => {
                let title = words[2..].join(" ");
                let (impact, fix) = texts[title.as_str()];
                seen.findings.push(Finding {
                    level: words[0].into(),
                    app: (words[1] != "-").then(|| words[1].into()),
                    evidence: "Seen a moment ago".into(),
                    impact: impact.into(),
                    fix: fix.into(),
                    title,
                });
            }
            "mistakes" => {
                let [groups, events] = [1, 2].map(|at| words[at].parse::<u64>().unwrap());
                for number in 0..groups {
                    // The first group has what is left over.
                    let more = if number == 0 { events % groups } else { 0 };
                    seen.mistakes.push(FalsePositive {
                        app: words[0].into(),
                        method: "POST".into(),
                        path: format!("/form/{number}"),
                        rule: "sqli-001".into(),
                        location: "body:note".into(),
                        events: events / groups + more,
                        clients: 4,
                        first: 0,
                        last: crate::store::now(),
                        example: format!("RKT-0000-{number:04}"),
                        why: "4 clients that triggered nothing else".into(),
                    });
                }
            }
            "path" => seen.mistakes.last_mut().unwrap().path = rest.into(),
            "ready" => {
                for number in 0..words[1].parse().unwrap() {
                    seen.readiness.push(Readiness {
                        app: words[0].into(),
                        rule: format!("rule-{number:03}"),
                        name: "A rule".into(),
                        state: "ready".into(),
                        why: "14 days without a suspected false positive".into(),
                        days: 14,
                        requests: 90_000,
                        events: 40,
                    });
                }
            }
            "down" => {
                let app = seen.apps.iter_mut().find(|app| app.name == rest).unwrap();
                *app = answering(rest, true);
            }
            "order" => {
                let groups = rest.split(" > ");
                let groups = groups.map(|group| group.split(", ").map(Into::into).collect());
                *order = groups.collect();
            }
            other => panic!("unknown word {other}"),
        }
    }
    for server in &mut servers {
        agree(&mut server.seen);
    }
    servers
}

/// Whether a step is what `order` calls this.
fn is(step: &AdviceStep, name: &str) -> bool {
    let task = step.task.as_ref().unwrap();
    let (name, app) = name.split_once('@').unwrap_or((name, ""));
    let same = match name {
        "mistakes" => step.step == MISTAKES,
        "ready" => step.step == READINESS,
        "down" => step.step == APP,
        title => step.step == FINDING && task.finding.as_deref() == Some(title),
    };
    same && (app.is_empty() || task.apps.iter().any(|known| known == app))
}

impl Server {
    fn group(&self, step: &AdviceStep) -> Option<usize> {
        let mut groups = self.order.iter();
        groups.position(|group| group.iter().any(|name| is(step, name)))
    }

    /// What is wrong with an answer.
    fn problems(&self, steps: &[AdviceStep]) -> Vec<String> {
        let mut problems = Vec::new();
        if steps.first().and_then(|step| self.group(step)) != Some(0) {
            problems.push("the first step is wrong".into());
        }
        let known: Vec<_> = steps.iter().filter_map(|step| self.group(step)).collect();
        if !known.is_sorted() {
            problems.push("the order is wrong".into());
        }
        problems
    }
}

/// The names of the application and the tasks that were sent, by number.
fn numbers(text: &str) -> usize {
    (1..)
        .take_while(|number| text.contains(&format!("| task {number} · ")))
        .count()
}

fn form(tasks: impl Iterator<Item = usize>) -> Value {
    let steps = tasks.map(|task| json!({ "task": task, "why": "It matters", "facts": [1] }));
    let form = json!({ "summary": "This is what to do.", "steps": steps.collect::<Vec<_>>() });
    calls(AdvisorProvider::Openai, &[(prompt::ANSWER, form)])
}

/// The set is only of use while it speaks like the security check.
#[test]
fn the_servers_have_the_words_of_the_security_check() {
    let source: Vec<_> = DOCTOR.split("\\\n").map(str::trim_start).collect();
    let source = source.concat();
    for (title, (impact, fix)) in texts() {
        for text in [title, impact, fix] {
            assert!(source.contains(text), "{text} is not in doctor.rs");
        }
    }
    let servers = servers();
    assert!(servers.len() >= 20);
    for server in &servers {
        let tasks = Tasks::new(&server.seen, |_| true);
        let steps = tasks
            .list
            .iter()
            .map(|task| task.advice(String::new(), Vec::new()));
        let steps: Vec<_> = steps.collect();
        for name in server.order.iter().flatten() {
            assert!(
                steps.iter().any(|step| is(step, name)),
                "{name} of {}",
                server.name
            );
        }
        // Each has a title of its own, and no text for something unknown.
        let titles: BTreeSet<_> = tasks.list.iter().map(|task| &task.title).collect();
        assert_eq!(titles.len(), tasks.list.len(), "{titles:?}");
        assert!(
            titles.iter().all(|title| !title.contains('"')),
            "{titles:?}"
        );
    }
}

/// Every title that the security check can give has something to do.
#[test]
fn every_finding_has_an_action() {
    let [doctor, networks] =
        [DOCTOR, NETWORKS].map(|text| text.split("#[cfg(test)]").next().unwrap());
    let mut found = 0;
    // The first is the function itself, and "ok" stands for what is fine.
    let parts = doctor.split("problem(").skip(2);
    let networks = networks.replace("panel_problem(", "");
    let parts = parts.chain(networks.split("problem(").skip(1));
    for part in parts.filter(|part| !part.starts_with("\"ok\"")) {
        // The level is a word or an expression, and the title follows it.
        let strings = part.split('"').skip(1).step_by(2);
        let title = strings
            .take(3)
            .find(|text| text.starts_with(|c: char| c.is_ascii_uppercase()));
        let title = title.unwrap();
        found += 1;
        let seen = Seen {
            findings: vec![Finding {
                level: "medium".into(),
                app: None,
                title: title.into(),
                evidence: String::new(),
                impact: String::new(),
                fix: String::new(),
            }],
            ..Seen::default()
        };
        let tasks = Tasks::new(&seen, |_| true);
        assert!(!tasks.list[0].title.starts_with("Look at \""), "{title}");
    }
    assert!(found >= 20, "{found}");
}

/// Whatever a model says, what is urgent comes first and nothing sensitive is sent.
#[tokio::test]
async fn what_is_urgent_stays_first() {
    // This model turns everything around, and names the least important three.
    let server = Pretend::start(|_, received| {
        let count = numbers(
            &received.json()["input"][0]["content"]
                .to_string()
                .replace("\\n", "\n"),
        );
        form((1..=count).rev().take(3)).into()
    })
    .await;
    let set = Set::new(
        "",
        settings("openai", "model-1", "sk-test"),
        &server.address,
    )
    .await;
    for made_up in servers() {
        let tasks = Tasks::new(&made_up.seen, |_| true);
        set.plant(made_up.seen.clone());
        let advice = set.next().await;
        let answer = advice.answer.expect(&made_up.name);
        let ranks = answer.steps.iter().map(|step| {
            let title = &step.task.as_ref().unwrap().title;
            tasks
                .list
                .iter()
                .find(|task| task.title == *title)
                .unwrap()
                .rank
        });
        let ranks: Vec<_> = ranks.collect();
        assert!(ranks.is_sorted(), "{}: {ranks:?}", made_up.name);
        assert_eq!(ranks[0], tasks.list[0].rank, "{}", made_up.name);
        let received = server.received();
        let sent = &received.last().unwrap().text;
        for hidden in ["shop", "blog", "10.0.0.7", "RKT-"] {
            assert!(
                !sent.contains(hidden),
                "{hidden} of {}: {sent}",
                made_up.name
            );
        }
    }
    assert_eq!(server.received().len(), servers().len());
}

/// Asks a real model about every server, and prints what it answered.
#[tokio::test]
#[ignore = "costs money, run it with cargo xtask advisor --question next"]
async fn measure_next() {
    let (settings, about, limit) = real();
    let new = async || Set::new("", settings.clone(), super::measure::REAL).await;
    let sets = [new().await, new().await, new().await, new().await];
    let servers = servers();
    let given = in_parts(sets, servers.len().min(limit), async |set: &Set, number| {
        set.plant(servers[number].seen.clone());
        set.next().await
    });
    let given = given.await;
    let (mut asked, mut right, mut first, mut failed, mut corrected) = (0, 0, 0, 0, 0);
    for (server, advice) in servers.iter().zip(given) {
        asked += 1;
        println!("\n{}", server.name);
        let Some(answer) = &advice.answer else {
            println!("  FAILED: {}", advice.error.unwrap_or_default());
            failed += 1;
            continue;
        };
        println!("  {} ({})", answer.summary, advice.model);
        for (step, number) in answer.steps.iter().zip(1..) {
            let task = step.task.as_ref().unwrap();
            println!("  {number}. {}: {} {:?}", task.title, step.why, task.facts);
        }
        if let Some(note) = &answer.note {
            println!("  note: {note}");
            corrected += usize::from(note.contains("Rakitra WAF"));
        }
        let problems = server.problems(&answer.steps);
        println!(
            "  {}",
            if problems.is_empty() {
                "right".into()
            } else {
                problems.join(", ")
            }
        );
        right += usize::from(problems.is_empty());
        first += usize::from(problems.iter().all(|problem| !problem.contains("first")));
    }
    let percent = |part: usize| 100.0 * part as f64 / asked.max(1) as f64;
    println!("\n{about}: {asked} servers, {failed} without an answer");
    println!(
        "The first step is right: {:.1}% (at least 95%)",
        percent(first)
    );
    println!(
        "The whole order is right: {:.1}% (at least 90%)",
        percent(right)
    );
    println!("Rakitra WAF had to correct the order: {corrected}");
    println!("Now read the reasons: at most 5% may point to a fact that does not support them.");
}
