// SPDX-License-Identifier: AGPL-3.0-only
//! The TUI in a terminal of 80x24, the way a person uses it (OP-21, UI-08).

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::harness::{BINARY, TRAVERSAL_RULE, Waf, eventually, free_addresses};

pub const DOWN: &str = "\u{1b}[B";
const RIGHT: &str = "\u{1b}[C";
pub const ESC: &str = "\u{1b}";

/// A person at a terminal.
pub struct Tty {
    process: Child,
    keys: ChildStdin,
    screen: Arc<Mutex<vt100::Parser>>,
}

impl Tty {
    pub fn open(waf: &Waf, columns: u16, environment: &str) -> Self {
        let socket = waf.socket().display().to_string();
        Self::run(
            columns,
            &format!("{environment} {BINARY} tui --socket '{socket}'"),
        )
    }

    pub fn run(columns: u16, command: &str) -> Self {
        // `echo` shows that the terminal is usable again afterwards.
        let command = format!(
            "stty rows 24 cols {columns}; env -u NO_COLOR TERM=xterm-256color {command}; \
             echo \"done $?\"; stty -a | tr ' ;' '\\n\\n' | grep -x -e echo -e icanon; sleep 60"
        );
        let mut script = Command::new("script");
        if cfg!(target_os = "macos") {
            script.args(["-q", "/dev/null", "/bin/sh", "-c", &command]);
        } else {
            script.args(["-qfec", &command, "/dev/null"]);
        }
        let mut process = script
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let screen = Arc::new(Mutex::new(vt100::Parser::new(24, columns, 0)));
        let mut out = process.stdout.take().unwrap();
        let seen = Arc::clone(&screen);
        std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while let Ok(count @ 1..) = out.read(&mut bytes) {
                seen.lock().unwrap().process(&bytes[..count]);
            }
        });
        Self {
            keys: process.stdin.take().unwrap(),
            process,
            screen,
        }
    }

    pub fn text(&self) -> String {
        self.screen.lock().unwrap().screen().contents()
    }

    #[track_caller]
    pub fn sees(&self, wanted: &str) -> &Self {
        assert!(
            eventually(|| self.text().contains(wanted)),
            "no \"{wanted}\" in:\n{}",
            self.text()
        );
        self
    }

    #[track_caller]
    fn no_longer_sees(&self, unwanted: &str) -> &Self {
        assert!(
            eventually(|| !self.text().contains(unwanted)),
            "\"{unwanted}\" stays in:\n{}",
            self.text()
        );
        self
    }

    /// Presses keys, and waits for what they lead to. A page shows its title and keys before it
    /// has its data, and most keys do nothing until then.
    #[track_caller]
    pub fn press(&mut self, keys: &str, wanted: &str) -> &mut Self {
        self.no_longer_sees("Loading…");
        let before = self.text();
        self.keys.write_all(keys.as_bytes()).unwrap();
        self.keys.flush().unwrap();
        // What is wanted can already be visible behind a window. Esc and a next key that arrive
        // together are read as Alt and that key. Some windows stay open, so this may time out.
        if keys == ESC {
            let deadline = Instant::now() + Duration::from_secs(3);
            while self.text() == before && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.sees(wanted);
        self
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// An editor that runs this `sed` command, or only looks when it is empty.
fn editor(waf: &Waf, name: &str, sed: &str) -> String {
    let path = waf.path(name);
    let script = format!("#!/bin/sh\nsed '{sed}' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    format!("EDITOR='{}'", path.display())
}

#[test]
fn follows_events_and_blocks_an_address() {
    let waf = Waf::start("block");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online")
        .sees("The web panel has no account yet");
    tty.press("3", "Nothing yet");
    waf.get("shop.test", "/download?file=../../etc/passwd", "");
    // Arrives without a key.
    tty.sees("⊘ Blocked").sees("Path traversal");
    tty.press("\r", "with status 403")
        .sees("»../«../etc/passwd");
    tty.press("\t", "GET /download?file=../../etc/passwd");
    tty.press(
        "c",
        "--url 'https://shop.test/download?file=../../etc/passwd'",
    );
    tty.press(ESC, "[b] block IP");
    // From the event: only the period is missing.
    tty.press("b", "Add to the lists").sees("127.0.0.1");
    tty.press("\r", "[Enter] apply")
        .sees("⊘ Blocked  127.0.0.1  shop");
    tty.press("\r", "✓ Entries changed: 1.");
    assert!(waf.get("shop.test", "/", "").starts_with("HTTP/1.1 403"));
    tty.press("4\t", "[IPs and countries]").sees("127.0.0.1");
    tty.press("d", "Remove from the lists")
        .sees("[Enter] apply");
    tty.press("\r", "Everyone may come in");
    assert!(waf.get("shop.test", "/", "").starts_with("HTTP/1.1 200"));

    let log = waf.ask(&["audit", "--action", "access"]);
    let interfaces: Vec<_> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["interface"])
        .collect();
    assert_eq!(interfaces, ["tui", "tui"]);
}

#[test]
fn loosening_needs_the_name() {
    let waf = Waf::start("block");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press(":app shop mode detect\r", "weakens protection")
        .sees("Type shop");
    tty.press("sho\r", "Type shop to approve.");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["mode"],
        "block"
    );
    tty.press("p\r", "✓ Applied as version 2.");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["mode"],
        "detect"
    );
    // And back, from the history.
    tty.press("7\t\t\t\t\t", "[Configuration]")
        .sees("2 ● in use");
    tty.press(&format!("{DOWN}b"), "Go back to version 1")
        .sees("+++ new");
    tty.press("\r", "✓ Applied as version 3.");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["mode"],
        "block"
    );
}

#[test]
fn changes_an_application_as_a_draft() {
    let waf = Waf::start("block");
    let editor = editor(&waf, "edit.sh", "s/^threshold: 7/threshold: 4/");
    let mut tty = Tty::open(&waf, 80, &editor);
    tty.sees("● Online");
    tty.press("2", "shop.test")
        .press("\r", "[Overview]")
        .sees("● Answers");
    tty.press("\t\t\t", "[Detection]")
        .sees("Points needed to block");
    tty.press(&format!("{DOWN}\r"), "[Esc] cancel");
    tty.press("\u{15}seven\r", "not a whole number");
    tty.press("\u{15}7\r", "(not saved yet)");
    // The draft goes through the editor, and nothing is saved yet.
    tty.press("e", "Press s to review");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["threshold"],
        5
    );
    tty.press("s", "threshold: 4}")
        .press("\r", "✓ Applied as version 2.");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["threshold"],
        4
    );
    // Leaving asks first.
    tty.press("\u{1b}[A", "> Protection")
        .press(&format!("{RIGHT}{RIGHT}"), "(not saved yet)");
    // Someone else is faster, and their change is not overwritten.
    let done = waf.cli(&["app", "set", "shop", "threshold=3", "--yes"]);
    assert!(done.status.success(), "{done:?}");
    tty.press("s", "✕ Refused, nothing changed")
        .press(ESC, "> Protection")
        // Two Esc keys that arrive together are read as one key, so the first has to be done.
        .no_longer_sees("✕ Refused");
    tty.press(ESC, "Discard changes")
        .press(&format!("{RIGHT}\r"), "SERVERS");
    assert_eq!(
        waf.ask(&["app", "show", "shop"])["settings"]["mode"],
        "block"
    );
}

#[test]
fn adds_an_application_and_rules() {
    let waf = Waf::launch(|_| "apps: []\n".to_owned() + TRAVERSAL_RULE);
    let editor = editor(
        &waf,
        "edit.sh",
        "s/patch-001/deny-example/; s/^score: .*/score: 9/",
    );
    let mut tty = Tty::open(&waf, 80, &editor);
    tty.sees("Add your first application");
    tty.press("\r", "1 Address");
    tty.press("\r", "Domain is required");
    let upstream = waf.upstream_address();
    // The wizard may still be asking the server what can be chosen, and then says to try again.
    tty.keys
        .write_all(format!("fresh.test\t{upstream}\tfresh\r").as_bytes())
        .unwrap();
    eventually(|| {
        if tty.text().contains("the choices are not loaded yet") {
            tty.keys.write_all(b"\r").unwrap();
            std::thread::sleep(Duration::from_millis(500));
        }
        tty.text().contains("Also watched for")
    });
    tty.sees("Also watched for").sees("connected");
    tty.press("\r", "Certificate").press("\r", "Attacks");
    tty.press("\r", "[Enter] apply")
        .press("\r", "make these records");
    tty.press(ESC, "Front page").press(ESC, "fresh.test");
    assert!(waf.get("fresh.test", "/", "").starts_with("HTTP/1.1 200"));

    tty.press("4", "traversal-001");
    tty.press("n", "Add rule deny-example")
        .sees("[Enter] apply");
    tty.press("\r", "✓ Applied");
    assert_eq!(
        waf.ask(&["rule", "show", "deny-example"])["settings"]["score"],
        9
    );
    // The list is asked for again after a change, and the new rule is not in the old one.
    tty.sees("Block access to the example path");
    // Tries it on a request that is not sent anywhere.
    tty.press("/deny\r\r", "[t] test")
        .press("t", "not sent anywhere");
    tty.press("\t\u{15}/example/1\r", "✓ Matches in path");
}

#[test]
fn duplicates_an_application_and_writes_what_it_shows_to_files() {
    let waf = Waf::start("block");
    waf.get("shop.test", "/download?file=../../etc/passwd", "");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");

    tty.press("2", "shop.test")
        .press("\r", "[Overview]")
        .sees("● Answers");
    tty.press("c", "Duplicate shop");
    tty.press(&format!("branch{DOWN}branch.test\r"), "[Enter] apply");
    tty.press("\r", "✓ Applied as version 2.");
    let copy = waf.ask(&["app", "show", "branch"]);
    assert_eq!(copy["settings"]["domains"][0], "branch.test");
    assert_eq!(copy["settings"]["mode"], "block");

    // The block page of a draft that is not saved.
    let page = waf.path("block.html").display().to_string();
    tty.press(&"\t".repeat(8), "[Block page]");
    tty.press(&format!("{DOWN}\r"), "[Esc] cancel");
    tty.press("Shop is closed\r", "(not saved yet)");
    tty.press("p", "Block page preview");
    tty.press(&format!("\u{15}{page}\r"), "[Enter] apply");
    tty.press("\r", "Written to");
    let written = std::fs::read_to_string(&page).unwrap();
    assert!(written.contains("Shop is closed"), "{written}");
}

#[test]
fn chooses_own_dates_for_the_statistics_and_exports_them() {
    let waf = Waf::start("block");
    waf.get("shop.test", "/download?file=../../etc/passwd", "");
    // The day of that request, as the server writes it.
    let mut day = String::new();
    assert!(eventually(|| {
        let listed = waf.cli(&["events", "list"]).stdout;
        day = String::from_utf8_lossy(&listed).chars().take(10).collect();
        day.starts_with("20")
    }));
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press("3\t\t\t\t", "< 24 hours >");
    tty.press("d", "Choose dates");
    tty.press(&format!("2000-02-30{DOWN}2000-03-01\r"), "not a date");
    tty.press(ESC, "[p] period");
    tty.press("d", "Choose dates");
    tty.press(
        &format!("{day}{DOWN}{day}\r"),
        &format!("< {day} to {day} >"),
    )
    .sees("Path traversal");

    let file = waf.path("statistics.json").display().to_string();
    tty.press("X", "A new file on this server");
    tty.press(&format!("\u{15}{file}\r"), "Written to");
    let written = std::fs::read_to_string(&file).unwrap();
    let found: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert!(found["since"].as_i64().unwrap() > 0);
    // Back to the fixed periods.
    tty.press("p", "< 24 hours >");
}

#[test]
fn shows_a_token_until_it_is_saved() {
    let waf = Waf::start("detect");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press("6", "[6 DNS]")
        .sees("No DNS provider is connected");
    tty.press("7\t", "[API tokens]");
    tty.press("nmonitor\r", "Events (view) for all applications, 90 days");
    tty.press("\r", "not be shown again");
    // Neither of them may close it.
    tty.press(ESC, "[Enter] saved, close");
    tty.press("q", "[Enter] saved, close");
    tty.press("\r", "● Active").sees("monitor");
    assert!(!tty.text().contains("not be shown again"));
}

#[test]
fn sets_metrics_and_syslog() {
    let waf = Waf::start("detect");
    let [metrics, siem] = free_addresses();
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press("5\t\t", "This is off");
    tty.press("e", "Share the numbers");
    tty.press(&format!("\u{15}{metrics}{DOWN}{RIGHT}\r"), "+  token_file:");
    tty.press("\r", "not be shown again").sees("rwm_");
    tty.press("\r", "Ready to be read").sees("required");
    // The tab is there before its list is, and keys do nothing until then.
    tty.press("7\t\t", "[Notifications]").sees("Telegram");
    tty.press(&format!("{DOWN}{DOWN}{DOWN}\r"), "Log server (SIEM)");
    tty.press(&format!("{siem}{DOWN}{RIGHT}\r"), "+  protocol: tcp");
    // Nobody listens there.
    tty.press("\r", "✕ cannot connect");
    tty.press("w", "When do you want a message?");
    tty.press(&format!("{RIGHT}\r"), "+  block_spikes: false");
    tty.press(
        "\r",
        "You get a message when: an application is down, a certificate",
    );
}

#[test]
fn opens_the_panel_for_other_computers() {
    let waf = Waf::start("detect");
    let [address] = free_addresses();
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press(":panel\r", "Closed for other computers");
    tty.press("e", "Allow other computers");
    let form = format!(
        "waf.shop.test{DOWN}127.0.0.1{DOWN}198.51.100.0/24{DOWN}\u{15}x-real-ip{DOWN}\
         \u{15}{address}{DOWN}{DOWN}{DOWN}{DOWN}{RIGHT}\r"
    );
    tty.press(&form, "+  accept_terms: true");
    tty.press("\r", "Applied as version");
    tty.press("\r", "make these records")
        .press(ESC, "127.0.0.1/32")
        .sees("https://waf.shop.test");
    let status = waf.ask(&["panel", "status"]);
    assert_eq!(status["acme"], true, "{status}");
    assert_eq!(status["trusted_proxies"][0], "198.51.100.0/24", "{status}");
    assert_eq!(status["client_ip_header"], "x-real-ip");
}

#[test]
fn shows_the_cluster() {
    let waf = Waf::start("detect");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press("5\t", "This server works on its own");
}

#[test]
fn sets_retention_and_exports() {
    let waf = Waf::start("block");
    waf.get("shop.test", "/a?f=../../etc/passwd", "");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    tty.press("7\t\t\t\t", "at most 1024 MB");
    tty.press("e", "Events (days)");
    // Deleting earlier has to be typed out.
    tty.press("\u{15}7\r", "event_days: 7")
        .sees("Type data to approve");
    tty.press("data\r", "Applied as version");
    tty.press("\r", "kept 7 days,");

    tty.press("3", "Path traversal");
    tty.press("x", "A new file on this server");
    let file = waf.path("all.jsonl");
    let path = file.to_str().unwrap();
    tty.press(&format!("\u{15}{path}\r"), "Everything matching");
    tty.press("\r", "Rows written: 1");
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
}

#[test]
fn makes_and_restores_a_backup() {
    let waf = Waf::start("block");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    // The tab is there before its content is, and keys do nothing until then.
    tty.press("5\t\t\t", "[Backup]")
        .sees("Backups are not set up yet");
    tty.press("s", "Repeat");
    let passphrase = "passphrase used for tests";
    let typed = format!("{DOWN}{DOWN}{passphrase}{DOWN}{passphrase}\r");
    tty.press(&typed, "passphrase_file");
    tty.press("\r", "Applied as version");
    tty.press("\r", "set");
    tty.press("n", "one encrypted");
    tty.press("\r", "created.");
    // The message names the file too, so wait for the list.
    tty.press("\r", "The newest backup is from");
    tty.press("r", "The one used when the backup was made");
    tty.press(&format!("{passphrase}\r"), "Type restore");
    tty.press("restore\r", "The restore is ready");
    tty.press("\r", "waiting for the service");
    tty.press("c", "Nothing will change");
    tty.press("\r", "cancelled");
}

#[test]
fn works_without_colors_and_gives_the_terminal_back() {
    let waf = Waf::start("detect");
    let mut tty = Tty::open(&waf, 80, "NO_COLOR=1");
    tty.sees("● Online")
        .sees("◐ 2 applications only record, without blocking");
    {
        let screen = tty.screen.lock().unwrap();
        let screen = screen.screen();
        for (row, column) in (0..24).flat_map(|row| (0..80).map(move |column| (row, column))) {
            let cell = screen.cell(row, column).unwrap();
            let colors = (cell.fgcolor(), cell.bgcolor());
            assert_eq!(colors, (vt100::Color::Default, vt100::Color::Default));
        }
    }
    tty.press("q", "done 0").sees("icanon").sees("echo");
    assert!(!tty.screen.lock().unwrap().screen().alternate_screen());
}

#[test]
fn ends_without_a_crash_when_its_window_is_closed() {
    let waf = Waf::start("detect");
    let status = waf.path("status.txt");
    // The shell outlives the window, to write down how it ended.
    let command = format!(
        "/bin/sh -c 'trap : HUP; {BINARY} tui --socket \"{}\"; echo $? > \"{}\"'",
        waf.socket().display(),
        status.display()
    );
    let mut tty = Tty::run(80, &command);
    tty.sees("● Online");
    tty.process.kill().unwrap();
    let ended = || std::fs::read_to_string(&status).unwrap_or_default();
    assert!(eventually(|| ended().ends_with('\n')), "it still runs");
    // 0 when the signal came first, 1 when drawing failed first. A crash has 101 or 134.
    assert!(["0\n", "1\n"].contains(&ended().as_str()), "{}", ended());
}

#[test]
fn a_wide_terminal_shows_the_list_and_the_detail() {
    let waf = Waf::start("detect");
    let mut tty = Tty::open(&waf, 140, "");
    tty.sees("● Online");
    tty.press("2", "shop.test").press("\r", "[Overview]");
    // The other application is only in the list.
    tty.sees("down.test").sees("[Overview]");
}

#[test]
fn survives_a_restart_of_the_server() {
    let mut waf = Waf::start("detect");
    let mut tty = Tty::open(&waf, 80, "");
    tty.sees("● Online");
    waf.stop();
    tty.sees("✕ Disconnected");
    waf.start_again();
    tty.sees("● Online");
    tty.press("2", "shop.test");
}

#[test]
fn needs_a_terminal() {
    let output = Command::new(BINARY)
        .args(["tui", "--socket", "/does/not/exist"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("needs a terminal"), "{message}");
}
