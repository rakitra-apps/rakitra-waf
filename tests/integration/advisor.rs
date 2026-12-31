// SPDX-License-Identifier: AGPL-3.0-only
//! The AI Advisor on the command line and in the TUI, with a real request.
//!
//! No test here reaches a provider: questions go to [`Answering`]. The conversation itself is tested
//! in `rakitra-control/src/advisor/ask_tests.rs`, with servers that pretend to be the providers.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::harness::{BINARY, TRAVERSAL_RULE, Waf, eventually, exchange};
use crate::tui::{DOWN, ESC, Tty};

#[test]
fn shows_the_facts_without_what_is_sensitive() {
    let waf = Waf::launch(|setup| {
        format!(
            "apps: [{{name: tokomawar, domains: [toko-mawar.test], upstreams: ['{}'], mode: block}}]
{TRAVERSAL_RULE}",
            setup.upstream
        )
    });
    let body = "name=Kelinci&card=4111111111111111\
                &note=call+0812+3456+7890+about+../../../etc/passwd";
    let request = format!(
        "POST /user/budi@example.org/pay?token=gajah&page=2 HTTP/1.1\r\nHost: toko-mawar.test\r\n\
         Cookie: kuda=zebra\r\nX-Api-Key: singa\r\nUser-Agent: Mozilla/5.0\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(
        crate::harness::connect(([127, 0, 0, 1], waf.proxy_port()).into()),
        request.as_bytes(),
    );
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let mut events = serde_json::Value::Null;
    assert!(eventually(|| {
        events = waf.ask(&["events", "list"]);
        events.as_array().is_some_and(|list| !list.is_empty())
    }));
    let id = events[0]["id"].as_str().unwrap();

    let shown = waf.cli(&["advisor", "event", id, "--show-facts"]);
    assert!(shown.status.success(), "{shown:?}");
    let shown = String::from_utf8(shown.stdout).unwrap();
    let (sent, names) = shown.split_once("Only you see these names").unwrap();
    for part in [
        "Nothing was sent",
        "call [phone number] about ../../../«etc/passwd»",
        "card = [card number]",
        "token = [hidden]",
        "page = 2",
        "/user/[email]/pay",
        "traversal-001",
        "application 1",
    ] {
        assert!(sent.contains(part), "{part} not in\n{shown}");
    }
    for hidden in [
        "Kelinci",
        "4111",
        "0812",
        "budi",
        "gajah",
        "kuda",
        "zebra",
        "singa",
        "mawar",
        "127.0.0.1",
        id,
    ] {
        assert!(!sent.contains(hidden), "{hidden} in\n{sent}");
    }
    assert!(names.contains("tokomawar") && names.contains(id));

    let next = waf.ask(&["advisor", "next", "--show-facts"]);
    let text = next["facts"].to_string();
    assert!(text.contains("Security check"), "{text}");
    for hidden in ["mawar", "127.0.0.1"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }

    assert!(text.contains("task 1 · "), "{text}");

    // It is off.
    for question in [&["advisor", "event", id][..], &["advisor", "next"]] {
        let refused = waf.cli(question);
        assert!(!refused.status.success());
        let text = String::from_utf8(refused.stderr).unwrap();
        assert!(text.contains("the AI Advisor is off"), "{text}");
    }
}

/// Stands before the socket of a real server. It answers questions to the Advisor itself, and
/// passes on everything else.
struct Answering {
    socket: PathBuf,
    /// The path and body of the questions.
    received: Arc<Mutex<Vec<(String, Value)>>>,
}

/// How often the client has to ask before there is an answer. `None`: there never is one.
type Patience = Option<usize>;

/// In place of an event: "What should I do first?"
const NEXT: &str = "next";
/// In place of an event: "Can this rule start to block?"
const RULE: &str = "trial-1";

fn advice(state: &str, event: &str) -> Value {
    let mut advice = json!({
        "id": "a1", "state": state, "time": 1_798_500_000_000_i64,
        "person": "Ana", "provider": "DeepSeek", "model": "pretend-1", "tested": false,
        "looked": ["This event", "Similar events"], "error": null, "answer": null,
        "facts": [], "names": [], "helped": null,
        "question": match event {
            NEXT => "next",
            RULE => "ready",
            _ => "event",
        },
        "event": (event != NEXT && event != RULE).then_some(event),
        "rule": (event == RULE).then_some(event),
    });
    if state == "done" && event == RULE {
        advice["answer"] = json!({
            "verdict": "wait", "summary": "Customers write such words.",
            "reasons": [{ "text": "Many did the same", "facts": [2] }], "note": null,
            "steps": [
                { "step": "check_mistakes", "why": "Let them through first", "warning": null },
                { "step": "try_replay", "why": "It shows who is stopped", "warning": null },
            ],
        });
        return advice;
    }
    if state == "done" && event == NEXT {
        let task = |title: &str, apps: &[&str], done: bool| json!({ "title": title, "apps": apps, "finding": null, "facts": [1], "done": done });
        advice["answer"] = json!({
            "verdict": "", "summary": "Two things are left.", "reasons": [], "note": null,
            "steps": [
                { "step": "open_finding", "why": "Passwords can be read", "warning": null,
                  "task": task("Turn on HTTPS for shop", &["shop"], false) },
                { "step": "open_mistakes", "why": "It was busy", "warning": null,
                  "task": task("Look at 4 possible mistakes in shop", &["shop"], true) },
                { "step": "open_readiness", "why": "They found nothing wrong", "warning": null,
                  "task": task("Let 2 rules start to block in shop", &["shop"], false) },
            ],
        });
        return advice;
    }
    if state == "done" {
        advice["answer"] = json!({
            "verdict": "visitor", "summary": "Customers write paths in this field.",
            "reasons": [{ "text": "Many did the same", "facts": [2] }],
            "steps": [
                { "step": "let_through", "why": "It is safe here", "warning": "Weaker for file." },
                { "step": "block_ip", "why": "Only if it goes on", "warning": null },
            ],
            "note": null,
        });
        advice["facts"] =
            json!([{ "number": 2, "about": "Similar events", "lines": ["31 visitors"] }]);
        advice["names"] = json!([{ "alias": "visitor 1", "name": "127.0.0.1" }]);
    }
    advice
}

/// A conversation with one message.
fn chat(state: &str, text: &str) -> Value {
    let part = |kind: &str, text: &str, facts: &[u32]| json!({ "kind": kind, "text": text, "facts": facts, "unknown": [] });
    let answer = match state {
        "done" => vec![
            part("found", "Nothing got through", &[1]),
            part("advice", "Look again tomorrow", &[]),
        ],
        _ => Vec::new(),
    };
    json!({
        "id": "c1", "title": text, "state": "open", "started": 1_798_500_000_000_i64,
        "ends": 1_798_586_400_000_i64, "room": 29,
        "names": [{ "alias": "visitor 1", "name": "203.0.113.9" }],
        "messages": [{
            "number": 1, "time": 1_798_500_000_000_i64, "text": text,
            "sent": "What did [visitor 1] do?", "state": state, "looked": ["Incidents"],
            "facts": [{ "number": 1, "about": "Incidents", "lines": ["visitor 1: 31 events"] }],
            "answer": answer, "error": null, "provider": "DeepSeek", "model": "pretend-1",
            "tested": false,
        }],
    })
}

impl Answering {
    fn start(waf: &Waf, patience: Patience) -> Self {
        let socket = waf.path("answering.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (real, record) = (waf.socket(), Arc::clone(&received));
        std::thread::spawn(move || {
            let mut event = String::new();
            let mut left = patience;
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let Some((head, body)) = read(&mut stream) else {
                    continue;
                };
                let path = head.split(' ').nth(1).unwrap_or_default();
                let question = path.strip_prefix("/api/v1/advisor/").filter(|rest| {
                    !["facts", "test", "chat-"]
                        .iter()
                        .any(|own| rest.starts_with(own))
                });
                let Some(question) = question else {
                    let head = head.replacen("\r\n", "\r\nConnection: close\r\n", 1);
                    let answer = exchange(
                        UnixStream::connect(&real).unwrap(),
                        &[head.as_bytes(), &body].concat(),
                    );
                    let _ = stream.write_all(answer.as_bytes());
                    continue;
                };
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let answer = match question {
                    "ask" => {
                        let about = body["event"].as_str().or(body["rule"].as_str());
                        event = about.unwrap_or(NEXT).into();
                        assert_eq!(
                            body["question"],
                            match &*event {
                                NEXT => "next",
                                RULE => "ready",
                                _ => "event",
                            }
                        );
                        left = patience;
                        advice("thinking", &event)
                    }
                    "answers/a1" => match &mut left {
                        Some(0) => advice("done", &event),
                        Some(left) => {
                            *left -= 1;
                            advice("thinking", &event)
                        }
                        None => advice("thinking", &event),
                    },
                    "chats" if head.starts_with("GET") => json!([]),
                    "chats/c1/delete" => json!({ "message": "the conversation was deleted" }),
                    "chats" | "chats/c1" if !body.is_null() => {
                        event = body["text"].as_str().unwrap().into();
                        left = patience;
                        chat("thinking", &event)
                    }
                    "chats/c1" => match &mut left {
                        Some(0) => chat("done", &event),
                        Some(left) => {
                            *left -= 1;
                            chat("thinking", &event)
                        }
                        None => chat("thinking", &event),
                    },
                    "chats/c1/stop" => chat("stopped", &event),
                    "answers/a1/stop" => advice("stopped", &event),
                    "answers/a1/feedback" => json!({ "message": "thank you, noted" }),
                    _ if event.is_empty() => Value::Null,
                    _ => advice("done", &event),
                };
                record.lock().unwrap().push((question.to_owned(), body));
                let answer = answer.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        Self { socket, received }
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command.args(arguments).arg("--socket").arg(&self.socket);
        command
    }

    fn cli(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().unwrap()
    }

    fn received(&self, question: &str) -> Vec<Value> {
        let received = self.received.lock().unwrap();
        let found = received.iter().filter(|(name, _)| name == question);
        found.map(|(_, body)| body.clone()).collect()
    }
}

/// One request: its head and its body.
fn read(stream: &mut UnixStream) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    let lower = head.to_lowercase();
    let length = lower
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"));
    let mut body = vec![0; length.map_or(0, |length| length.trim().parse().unwrap())];
    stream.read_exact(&mut body).unwrap();
    Some((head, body))
}

/// Turns the Advisor on with a key that nobody accepts, and returns the ID of a blocked request.
fn turn_on(waf: &Waf) -> String {
    let key = waf.path("key");
    std::fs::write(&key, "sk-not-a-real-key\n").unwrap();
    let key = key.to_str().unwrap();
    let company = [
        "advisor",
        "set",
        "--provider",
        "deepseek",
        "--key-file",
        key,
        "--model",
        "pretend-1",
        "--yes",
    ];
    let refused = waf.cli(&company);
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(
        !refused.status.success() && text.contains("sent to DeepSeek"),
        "{text}"
    );
    let done = waf.cli(&[&company[..], &["--accept-loosening"]].concat());
    assert!(done.status.success(), "{done:?}");

    waf.get("shop.test", "/download?file=../../etc/passwd", "");
    let mut events = Value::Null;
    assert!(eventually(|| {
        events = waf.ask(&["events", "list"]);
        events.as_array().is_some_and(|list| !list.is_empty())
    }));
    events[0]["id"].as_str().unwrap().into()
}

#[test]
fn is_set_up_on_the_command_line() {
    let waf = Waf::start("block");
    let off = waf.cli(&["advisor", "status", "--companies"]);
    let text = String::from_utf8(off.stdout).unwrap();
    for part in ["is off", "OpenAI, api.openai.com", "Stored    The People's"] {
        assert!(text.contains(part), "{part} not in\n{text}");
    }
    let refused = waf.cli(&["advisor", "set", "--provider", "openai", "--yes"]);
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(text.contains("choose a model with --model"), "{text}");

    turn_on(&waf);
    let state = waf.ask(&["advisor", "status"]);
    assert_eq!(
        (&state["enabled"], &state["key"], &state["provider"]),
        (&json!(true), &json!(true), &json!("deepseek"))
    );
    // The rest stays. The key of one company is not used for another.
    let limits = ["advisor", "set", "--questions-per-day", "7", "--yes"];
    assert!(waf.cli(&limits).status.success());
    let state = waf.ask(&["advisor", "status"]);
    assert_eq!(
        (&state["questions_per_day"], &state["model"]),
        (&json!(7), &json!("pretend-1"))
    );
    let other = [
        "advisor",
        "set",
        "--provider",
        "openai",
        "--model",
        "m-1",
        "--yes",
    ];
    let refused = waf.cli(&other);
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(text.contains("enter an API key of OpenAI"), "{text}");

    assert!(waf.cli(&["advisor", "off", "--yes"]).status.success());
    let text = String::from_utf8(waf.cli(&["advisor", "status"]).stdout).unwrap();
    assert!(text.contains("is off. Nothing is sent."), "{text}");
    assert!(!text.contains("not-a-real-key"));
}

#[test]
fn answers_on_the_command_line() {
    let waf = Waf::start("block");
    let id = turn_on(&waf);
    let answering = Answering::start(&waf, Some(1));
    let answer = answering.cli(&["advisor", "event", &id, "--sent"]);
    assert!(answer.status.success(), "{answer:?}");
    let progress = String::from_utf8(answer.stderr).unwrap();
    assert!(progress.contains("DeepSeek is reading the facts"));
    assert_eq!(progress.matches("Looks at: Similar events").count(), 1);
    let text = String::from_utf8(answer.stdout).unwrap();
    for part in [
        "Probably a real visitor\nCustomers write paths",
        "- Many did the same (fact 2)",
        "⚠ Weaker for file.",
        &format!("exception add --event {id} "),
        "access add 127.0.0.1",
        "Fact 2  Similar events\n    31 visitors",
    ] {
        assert!(text.contains(part), "{part} not in\n{text}");
    }
    let again = answering.cli(&["advisor", "event", &id, "--again", "--json"]);
    let found: Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(found["answer"]["verdict"], "visitor");
    let asked = answering.received("ask");
    assert_eq!(
        (&asked[0]["again"], &asked[1]["again"]),
        (&json!(false), &json!(true))
    );
    let helped = answering.cli(&["advisor", "helped", &id, "no"]);
    assert!(helped.status.success(), "{helped:?}");
    assert_eq!(
        answering.received("answers/a1/feedback"),
        [json!({ "helped": false })]
    );
}

#[test]
fn ctrl_c_stops_the_question_on_the_server() {
    let waf = Waf::start("block");
    let id = turn_on(&waf);
    let answering = Answering::start(&waf, None);
    let process = answering
        .command(&["advisor", "event", &id])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(eventually(|| !answering.received("answers/a1").is_empty()));
    let pid = process.id().to_string();
    let sent = Command::new("kill").args(["-INT", &pid]).status().unwrap();
    assert!(sent.success());
    let output = process.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("stopped. Nothing more is sent"), "{text}");
    assert_eq!(answering.received("answers/a1/stop").len(), 1);
}

#[test]
fn is_set_up_in_the_tui() {
    let waf = Waf::start("block");
    let socket = waf.socket().display().to_string();
    let mut tty = Tty::run(80, &format!("{BINARY} tui --socket '{socket}'"));
    tty.sees("● Online");
    tty.press("7\t\t\t", "[AI Advisor]")
        .sees("The Advisor is off")
        .sees("DeepSeek");
    tty.press(
        &format!("{DOWN}{DOWN}{DOWN}\r"),
        "People's Republic of China",
    );
    tty.press(ESC, "[e] use this company");
    tty.press("e", "Stored in: The People's Republic")
        .sees("Send matched value");
    tty.press("\r", "a key of DeepSeek is needed");
    tty.press("sk-not-a-real-key\r", "What you agree to:")
        .sees("Type DeepSeek to approve");
    assert!(!tty.text().contains("not-a-real"), "{}", tty.text());
    tty.press("DeepSeek\r", "The Advisor is on")
        .sees("100 of 100 questions are left today");
    assert_eq!(waf.ask(&["advisor", "status"])["model"], "deepseek-flash");
    tty.press("d", "+  enabled: false");
    tty.press("\r", "The Advisor is off");
}

#[test]
fn answers_in_the_tui() {
    let waf = Waf::start("block");
    turn_on(&waf);
    let answering = Answering::start(&waf, Some(1));
    let socket = answering.socket.display().to_string();
    let mut tty = Tty::run(80, &format!("{BINARY} tui --socket '{socket}'"));
    tty.sees("● Online");
    tty.press("3", "⊘ Blocked").sees("Path traversal");
    tty.press("\r", "with status 403").sees("[i] AI Advisor");
    // Opening it sends nothing, and neither does looking at the facts.
    tty.press("i", "A second opinion").sees("[i] ask");
    tty.press("s", "What is sent").sees("Fact 1");
    tty.sees("Application: application 1")
        .sees("Visitor: visitor 1");
    tty.press(ESC, "A second opinion");
    assert!(answering.received("ask").is_empty());

    tty.press("i", "DeepSeek is reading the facts…")
        .sees("[x] stop");
    tty.sees("Probably a real visitor")
        .sees("[e] open the form");
    tty.press("y", "You said yes.");
    // It is thanked for before the server has it.
    assert!(eventually(|| !answering
        .received("answers/a1/feedback")
        .is_empty()));
    assert_eq!(
        answering.received("answers/a1/feedback"),
        [json!({ "helped": true })]
    );
    tty.press("s", "What was sent").sees("31 visitors");
    tty.press(ESC, "Did this help?");
    // The person still fills in why, and nothing was changed until then.
    tty.press("e", "Let this through").sees("7d");
    tty.press(ESC, "Did this help?");
    tty.press("b", "Add to the lists").sees("127.0.0.1");
    assert_eq!(waf.ask(&["exception", "list"]), json!([]));
    assert_eq!(answering.received("ask").len(), 1);
}

#[test]
fn says_what_to_do_first_on_the_command_line() {
    let waf = Waf::start("block");
    turn_on(&waf);
    let answering = Answering::start(&waf, Some(1));
    let none = answering.cli(&["advisor", "helped", "next", "yes"]);
    assert!(!none.status.success());
    let answer = answering.cli(&["advisor", "next"]);
    assert!(answer.status.success(), "{answer:?}");
    let text = String::from_utf8(answer.stdout).unwrap();
    for part in [
        "Two things are left.\n\nWhat to do first\n1. Turn on HTTPS for shop\n",
        "   Passwords can be read (fact 1)\n   rakitra-waf doctor\n",
        "2. ✓ Look at 4 possible mistakes in shop (done)\n",
        "3. Let 2 rules start to block in shop\n",
    ] {
        assert!(text.contains(part), "{part} not in\n{text}");
    }
    let helped = answering.cli(&["advisor", "helped", "next", "yes"]);
    assert!(helped.status.success(), "{helped:?}");
    assert_eq!(
        answering.received("answers/a1/feedback"),
        [json!({ "helped": true })]
    );
}

#[test]
fn says_what_to_do_first_in_the_tui() {
    let waf = Waf::start("block");
    turn_on(&waf);
    let answering = Answering::start(&waf, Some(1));
    let socket = answering.socket.display().to_string();
    let mut tty = Tty::run(80, &format!("{BINARY} tui --socket '{socket}'"));
    tty.sees("● Online");
    tty.press("i", "What should I do first?").sees("[i] ask");
    // The real server says what it would send, and sends nothing.
    tty.press("s", "What is sent").sees("task 1 · ");
    tty.press(ESC, "What should I do first?");
    assert!(answering.received("ask").is_empty());
    tty.press("i", "Turn on HTTPS for shop")
        .sees("done")
        .sees("[3] open");
    tty.press("3", "[Ready to block?]");
    // The security check leads to the same answer.
    tty.press("5", "[Security check]").sees("[i] what first?");
    tty.press("i", "Two things are left.");
    tty.press("1", "[Security check]");
    assert_eq!(answering.received("ask").len(), 1);
}

/// Adds a rule that only records.
fn add_trial(waf: &Waf) {
    let file = waf.path("trial.yaml");
    let rule = format!(
        "id: {RULE}\nname: Trial\nmode: detect\nwhen: {{ field: query, contains: select }}\n"
    );
    std::fs::write(&file, rule).unwrap();
    waf.ask(&["rule", "add", &file.display().to_string(), "--yes"]);
}

#[test]
fn says_whether_a_rule_can_start_to_block() {
    let waf = Waf::start("block");
    turn_on(&waf);
    add_trial(&waf);
    // It found nothing yet. The real server says so itself, and asks nobody.
    let own = waf.ask(&["advisor", "ready", RULE]);
    assert_eq!(own["provider"], "", "{own}");
    assert_eq!(own["answer"]["verdict"], "wait", "{own}");
    let facts = waf.ask(&["advisor", "ready", RULE, "--show-facts"]);
    assert!(
        facts["facts"].to_string().contains("What it found"),
        "{facts}"
    );

    let answering = Answering::start(&waf, Some(1));
    let answer = answering.cli(&["advisor", "ready", RULE]);
    assert!(answer.status.success(), "{answer:?}");
    let text = String::from_utf8(answer.stdout).unwrap();
    for part in [
        "Better wait\nCustomers write such words.\n",
        "- Many did the same (fact 2)\n",
        "1. Look at the possible mistakes\n   Let them through first\n   rakitra-waf false-positive list\n",
        "rakitra-waf advisor helped trial-1 yes|no",
    ] {
        assert!(text.contains(part), "{part} not in\n{text}");
    }
    let helped = answering.cli(&["advisor", "helped", RULE, "no"]);
    assert!(helped.status.success(), "{helped:?}");

    let socket = answering.socket.display().to_string();
    let mut tty = Tty::run(80, &format!("{BINARY} tui --socket '{socket}'"));
    tty.sees("● Online");
    tty.press("4", "4 Protection");
    tty.press(":", ":");
    tty.press("ready\r", "[Ready to block?]").sees("Trial");
    tty.press("i", "Better wait").sees("[m] open them");
    tty.press("m", "[Blocked by mistake?]");
}

#[test]
fn chats_on_the_command_line() {
    let waf = Waf::start("block");
    turn_on(&waf);
    // It is a choice of its own.
    let refused = waf.cli(&["chat", "ask", "Hello"]);
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(
        !refused.status.success() && text.contains("AI chat is off"),
        "{text}"
    );
    let on = ["advisor", "set", "--chat", "look", "--yes"];
    assert!(!waf.cli(&on).status.success());
    let done = waf.cli(&[&on[..], &["--accept-loosening"]].concat());
    assert!(done.status.success(), "{done:?}");
    assert_eq!(waf.ask(&["advisor", "status"])["chat"]["mode"], "look");

    // The real server says what it would send, and sends nothing.
    let question = "What did 203.0.113.9 do? password=Kelinci123";
    let shown = waf.cli(&["chat", "ask", question, "--preview"]);
    let text = String::from_utf8(shown.stdout).unwrap();
    assert!(
        text.contains("Nothing was sent") && text.contains("[visitor 1]"),
        "{text}"
    );
    assert!(!text.contains("Kelinci123"), "{text}");
    assert_eq!(waf.ask(&["chat", "list"]), json!([]));

    let answering = Answering::start(&waf, Some(1));
    let answer = answering.cli(&["chat", "ask", question, "--sent"]);
    assert!(answer.status.success(), "{answer:?}");
    let progress = String::from_utf8(answer.stderr).unwrap();
    assert_eq!(
        progress.matches("Looks at: Incidents").count(),
        1,
        "{progress}"
    );
    let text = String::from_utf8(answer.stdout).unwrap();
    for part in [
        "Nothing got through (fact 1)\n",
        "What you could do: Look again tomorrow\n",
        "it changed nothing. DeepSeek, pretend-1 (not tested)",
        "What did [visitor 1] do?",
        "visitor 1: 31 events",
        "chat ask --in c1",
    ] {
        assert!(text.contains(part), "{part} not in\n{text}");
    }
    let deleted = answering.cli(&["chat", "delete", "c1"]);
    assert!(deleted.status.success(), "{deleted:?}");
}

#[test]
fn ctrl_c_stops_the_chat_on_the_server() {
    let waf = Waf::start("block");
    let answering = Answering::start(&waf, None);
    let process = answering
        .command(&["chat", "ask", "Hello"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(eventually(|| answering.received("chats/c1").len() > 1));
    let pid = process.id().to_string();
    let sent = Command::new("kill").args(["-INT", &pid]).status().unwrap();
    assert!(sent.success());
    let output = process.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Stopped. Nothing more is sent."), "{text}");
    assert_eq!(answering.received("chats/c1/stop").len(), 1);
}

#[test]
fn chats_in_the_tui() {
    let waf = Waf::start("block");
    turn_on(&waf);
    let on = [
        "advisor",
        "set",
        "--chat",
        "look",
        "--yes",
        "--accept-loosening",
    ];
    assert!(waf.cli(&on).status.success());
    let answering = Answering::start(&waf, Some(1));
    let socket = answering.socket.display().to_string();
    let mut tty = Tty::run(80, &format!("{BINARY} tui --socket '{socket}'"));
    tty.sees("● Online");
    tty.press(":ai chat\r", "Press n to ask something");
    tty.press("n", "[Enter] send");
    // The real server says what it would send, and sends nothing.
    tty.press("What did 203.0.113.9 do?", "203.0.113.9 do?");
    tty.press("\t", "[visitor 1]");
    assert!(answering.received("chats").iter().all(Value::is_null));
    tty.press(ESC, "[Enter] send");
    tty.press("\r", "Nothing got through")
        .sees("What you could do: Look again tomorrow");
    tty.press(ESC, "[i] write");
    tty.press("s", "What was sent").sees("31 events");
    let sent = answering.received("chats");
    let sent: Vec<_> = sent.iter().filter(|body| !body.is_null()).collect();
    assert_eq!(sent, [&json!({ "text": "What did 203.0.113.9 do?" })]);
}
