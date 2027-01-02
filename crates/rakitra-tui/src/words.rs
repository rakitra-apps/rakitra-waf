// SPDX-License-Identifier: AGPL-3.0-only
//! What the web panel calls things. The same words here, so that nobody has to learn them twice.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use rakitra_client::{Finding, RuleSummary};
use rakitra_rules::RuleAction;

use crate::theme::Tone;

/// What the rules look for.
pub fn category(name: &str) -> &str {
    match name {
        "command_injection" => "Command injection",
        "crlf" => "CRLF injection",
        "data_leak" => "Data leak",
        "error_leak" => "Error leak",
        "ldap_injection" => "LDAP injection",
        "malformed_body" => "Broken body",
        "path_traversal" => "Path traversal",
        "sql_injection" => "SQL injection",
        "ssrf" => "SSRF",
        "upload" => "Upload",
        "webshell" => "Webshell",
        "xpath_injection" => "XPath injection",
        "xss" => "XSS",
        "xxe" => "XXE",
        "access" => "IPs and countries",
        "limit" => "Size limits",
        "rate" => "Rate limits",
        "login" => "Login protection",
        "bot" => "Bot",
        "custom" => "Custom rules",
        "removed" => "Deleted rules",
        _ => name,
    }
}

/// What a detector does, for people who do not know its name.
pub fn detector_about(name: &str) -> &'static str {
    match name {
        "command_injection" => "Stops commands that would run on your server.",
        "crlf" => "Stops line breaks that add false headers to an answer.",
        "data_leak" => "Finds keys and passwords in the answers of your application.",
        "error_leak" => "Finds error details in answers that help attackers.",
        "ldap_injection" => "Stops commands for a user directory, such as Active Directory.",
        "malformed_body" => "Finds data that breaks its own format, which can hide an attack.",
        "path_traversal" => "Stops attempts to read files outside your website.",
        "sql_injection" => "Stops commands that would read or change your database.",
        "ssrf" => "Stops attempts to reach your internal network through your application.",
        "upload" => "Stops uploads of files that could run on your server.",
        "webshell" => "Stops programs that take over a server.",
        "xpath_injection" => "Stops commands for data that is stored as XML.",
        "xss" => "Stops scripts that would run in the browser of your visitors.",
        "xxe" => "Stops XML that reads files of your server.",
        _ => "Your own conditions.",
    }
}

pub fn detector_of(rule: &RuleSummary) -> Option<String> {
    let name = serde_json::to_value(rule.detector.as_ref()?).ok()?;
    name.as_str().map(Into::into)
}

/// What a rule does with a request that it matches.
pub fn action_text(action: RuleAction, score: u32) -> String {
    match action {
        RuleAction::Score => format!("Adds {score} to the score."),
        RuleAction::Block => "Blocks right away.".into(),
        RuleAction::Allow => "Skips the rules after it.".into(),
    }
}

/// The names of the rules, by their id. Filled as soon as the server told them.
#[derive(Clone, Default)]
pub struct Titles(Rc<RefCell<HashMap<String, String>>>);

impl Titles {
    pub fn learn(&self, rules: &[RuleSummary]) {
        let title = |rule: &RuleSummary| match detector_of(rule) {
            Some(name) => category(&name).to_owned(),
            None => rule.name.clone(),
        };
        let known = rules.iter().map(|rule| (rule.id.clone(), title(rule)));
        *self.0.borrow_mut() = known.collect();
    }

    /// What a rule finds. Its id when nothing else is known.
    pub fn of(&self, id: &str) -> String {
        const BUILT_IN: [(&str, &str); 12] = [
            ("access-country", "Country not allowed"),
            ("access-asn", "Network not allowed"),
            ("access-allow", "Not on the allow list"),
            ("access-", "IP on the deny list"),
            ("rate:", "Too many requests"),
            ("login:", "Too many sign-in attempts"),
            ("bot:", "Bot"),
            ("threat-", "Known bad address"),
            ("limit", "Request too large"),
            ("graphql", "GraphQL limit"),
            ("grpc", "Unknown gRPC method"),
            ("openapi", "Not on the API list"),
        ];
        if let Some(title) = self.0.borrow().get(id) {
            return title.clone();
        }
        let found = BUILT_IN.iter().find(|(start, _)| id.starts_with(start));
        found.map_or(id, |(_, title)| title).to_owned()
    }
}

/// `body:note` as words.
pub fn place(location: &str) -> String {
    let (source, name) = location.split_once(':').unwrap_or((location, ""));
    let kind = match source {
        "query" => "parameter",
        "body" => "field",
        "header" => "header",
        "cookie" => "cookie",
        _ => "",
    };
    if !name.is_empty() && !kind.is_empty() {
        return format!("the \"{name}\" {kind}");
    }
    match source {
        "path" => "the page address",
        "body" => "the form or data that was sent",
        "filename" => "the file name",
        "file" => "the uploaded file",
        "response" => "the answer of the application",
        _ => "the request",
    }
    .into()
}

/// What a match looks like to the rule, by its title.
pub fn looks_like(title: &str) -> &'static str {
    known_attack(title).unwrap_or("an attack")
}

/// Whether the title is the name of an attack, and not of a rule.
pub fn is_attack(title: &str) -> bool {
    known_attack(title).is_some()
}

fn known_attack(title: &str) -> Option<&'static str> {
    Some(match title {
        "SQL injection" => "a command for the database",
        "XSS" => "a script that would run in the browser of others",
        "Command injection" => "a command for the server",
        "Path traversal" => "a way to files outside the website",
        "SSRF" => "an address inside your own network",
        "Webshell" => "a program that takes over the server",
        "XXE" => "XML that reads files of the server",
        "LDAP injection" => "a command for the user directory",
        "XPath injection" => "a command for an XML query",
        "CRLF injection" => "extra lines for the answer of the server",
        _ => return None,
    })
}

/// Where a built-in check is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    Access,
    Limits,
    Bots,
    Sizes,
}

impl Setting {
    pub fn text(self) -> &'static str {
        match self {
            Self::Access => "Open IPs and countries",
            Self::Limits => "Change the limits",
            Self::Bots => "Change bot protection",
            Self::Sizes => "Change the size limits",
        }
    }
}

/// These are settings and not rules, so an exception cannot help.
pub fn setting_of(rule: &str) -> Option<Setting> {
    if rule.starts_with("access-") {
        Some(Setting::Access)
    } else if rule.starts_with("rate:") || rule.starts_with("login:") {
        Some(Setting::Limits)
    } else if rule.starts_with("bot:") {
        Some(Setting::Bots)
    } else {
        (rule == "limit").then_some(Setting::Sizes)
    }
}

/// `(action, what someone did)`, for a sentence that starts with their name.
const ACTIONS: [(&str, &str); 78] = [
    ("login", "signed in"),
    ("logout", "signed out"),
    ("denied", "tried something that is not allowed"),
    ("user.invite", "invited a person"),
    ("user.enroll", "finished setting up an account"),
    ("user.role", "changed the access of a person"),
    ("user.reset", "reset the sign-in of a person"),
    ("user.disable", "turned an account off"),
    ("user.enable", "turned an account on again"),
    ("user.password", "changed their password"),
    ("token.create", "created an API token"),
    ("token.revoke", "withdrew an API token"),
    ("app.add", "added an application"),
    ("app.change", "changed an application"),
    ("app.remove", "removed an application"),
    ("app.mode", "changed the protection of an application"),
    ("app.check", "tested an application"),
    ("app.test-upstream", "tested the address of an application"),
    ("app.unlock", "let a locked visitor sign in again"),
    ("rule.add", "added a rule"),
    ("rule.change", "changed a rule"),
    ("rule.remove", "removed a rule"),
    ("access.add", "added to the IP and country lists"),
    ("access.remove", "removed from the IP and country lists"),
    ("geoip.install", "installed a location database"),
    ("exception.add", "made an exception"),
    ("exception.extend", "extended an exception"),
    ("exception.revoke", "ended an exception"),
    ("event.judge", "decided about a blocked request"),
    ("event.export", "downloaded events"),
    ("incident.report", "made a report of an incident"),
    ("config.apply", "changed the configuration"),
    ("config.rollback", "went back to an earlier configuration"),
    ("config.reload", "loaded the configuration file again"),
    ("patch.check", "looked for new fixes"),
    ("patch.apply", "installed a fix"),
    ("patch.remove", "removed a fix"),
    // The feature is gone, but the audit log still has these.
    ("suggestion.ask", "asked for AI suggestions"),
    ("suggestion.approve", "approved an AI suggestion"),
    ("schema.approve", "approved an API schema"),
    ("data.change", "changed what is kept"),
    ("metrics.change", "changed monitoring"),
    ("live.change", "changed the live traffic"),
    ("share.create", "made a link to the live traffic"),
    ("share.open", "opened a link to the live traffic"),
    ("share.renew", "renewed a link to the live traffic"),
    (
        "share.release",
        "released the device of a link to the live traffic",
    ),
    ("share.revoke", "withdrew a link to the live traffic"),
    ("notifications.change", "changed the notifications"),
    ("syslog.change", "changed the log server"),
    (
        "remote-access.change",
        "changed access from other computers",
    ),
    ("vpn-access.change", "changed the panel in the VPN"),
    ("dns.settings", "changed the DNS providers"),
    ("dns.test", "tested a DNS provider"),
    ("dns.add", "added a DNS record"),
    ("dns.link", "pointed a domain to this server"),
    ("dns.trust", "trusted the addresses of Cloudflare"),
    ("dns.change", "changed DNS"),
    ("dns.remove", "removed a DNS record"),
    ("dns.import", "imported DNS records"),
    ("integrations.test", "sent a test message"),
    ("advisor.ask", "asked the AI Advisor"),
    ("advisor.chat", "asked the AI chat"),
    (
        "advisor.chat-delete",
        "deleted a conversation with the AI chat",
    ),
    ("advisor.change", "changed the AI Advisor"),
    ("advisor.test", "tested the AI Advisor"),
    ("backup.create", "made a backup"),
    ("backup.settings", "changed the backup settings"),
    ("backup.download", "downloaded a backup"),
    ("backup.remove", "deleted a backup"),
    ("backup.restore", "prepared to restore a backup"),
    ("backup.cancel", "cancelled restoring a backup"),
    ("backup.restored", "restored a backup"),
    ("update.check", "looked for updates"),
    ("update.stage", "prepared an update"),
    ("update.cancel", "cancelled an update"),
    ("update.installed", "installed an update"),
    ("audit.export", "downloaded the audit log"),
];

/// What someone did, from the name of the action in the audit log.
pub fn did<'a>(action: &'a str, result: &str) -> &'a str {
    if action == "login" && result != "ok" {
        return "could not sign in";
    }
    let found = ACTIONS.iter().find(|(name, _)| *name == action);
    found.map_or(action, |(_, text)| text)
}

/// The start of the actions, for the filter.
pub const AREAS: [(&str, &str); 28] = [
    ("", "Everything"),
    ("login", "Signing in"),
    ("denied", "Not allowed"),
    ("user.", "People"),
    ("token.", "API tokens"),
    ("app.", "Applications"),
    ("rule.", "Rules"),
    ("access.", "IPs and countries"),
    ("geoip.", "Location databases"),
    ("patch.", "Fixes for known holes"),
    ("schema.", "API schemas"),
    ("event.", "Events"),
    ("incident.", "Incidents"),
    ("exception.", "Exceptions"),
    ("config.", "Configuration"),
    ("notifications.", "Notifications"),
    ("syslog.", "Log server"),
    ("remote-access.", "Remote access"),
    ("vpn-access.", "Panel in the VPN"),
    ("dns.", "DNS"),
    ("metrics.", "Monitoring"),
    ("live.", "Live traffic"),
    ("share.", "Links to the live traffic"),
    ("advisor.", "AI Advisor"),
    ("backup.", "Backups"),
    ("update.", "Updates"),
    ("data.", "Data and privacy"),
    ("audit.", "Audit log downloads"),
];

pub fn interface(name: &str) -> &str {
    match name {
        "web" => "in the panel",
        "cli" => "on the command line",
        "tui" => "in the terminal screens",
        "api" => "by a program",
        "system" => "by itself",
        _ => name,
    }
}

/// What each role is for.
pub fn role_about(role: &str) -> &'static str {
    match role {
        "viewer" => "Looks at applications, events, and statistics. Cannot change anything.",
        "operator" => {
            "Handles daily work: decides about blocked visitors, makes exceptions, blocks IPs, and \
             turns protection on or off."
        }
        "admin" => "Can do everything, also change rules and settings, and manage people.",
        _ => "",
    }
}

/// `(what it is, to see it, to change it, what changing is called when that word misleads)`
type Area = (&'static str, &'static str, &'static str, bool);
const SCOPES: [Area; 13] = [
    ("Applications", "apps:read", "apps:mode", false),
    ("Rules", "rules:read", "", false),
    ("IPs and countries", "access:read", "access:write", false),
    ("Events", "events:read", "events:write", false),
    ("Exceptions", "exceptions:read", "exceptions:write", false),
    ("Try a change", "", "replay", true),
    ("AI Advisor", "", "advisor:ask", true),
    ("AI chat", "", "advisor:chat", true),
    ("Configuration", "config:read", "config:write", false),
    ("Security check", "doctor:read", "", false),
    ("Audit log", "audit:read", "", false),
    ("Backups", "", "backup:write", true),
    ("Updates", "", "update:write", true),
];

/// What a program may do with a token: `Events (view and change)`.
pub fn scopes(names: &[String]) -> String {
    let has = |name: &str| !name.is_empty() && names.iter().any(|known| known == name);
    let mut parts = Vec::new();
    for (label, view, change, whole) in SCOPES {
        match (has(view), has(change)) {
            (_, true) if whole => parts.push(label.to_owned()),
            (true, true) => parts.push(format!("{label} (view and change)")),
            (true, false) => parts.push(format!("{label} (view)")),
            (false, true) => parts.push(format!("{label} (change)")),
            (false, false) => {}
        }
    }
    let known = |name: &str| {
        let mut all = SCOPES.iter();
        all.any(|(_, view, change, _)| *view == name || *change == name)
    };
    parts.extend(names.iter().filter(|name| !known(name)).cloned());
    parts.join(", ")
}

/// Whether a rule can start to block.
pub fn readiness(state: &str) -> (&'static str, Tone) {
    match state {
        "ready" => ("✓ Safe to start", Tone::Good),
        "review" => ("⚑ Check the mistakes first", Tone::Attention),
        _ => ("◐ Still collecting", Tone::Muted),
    }
}

/// How soon a problem needs someone.
pub fn urgency(level: &str) -> (&'static str, Tone) {
    match level {
        "critical" => ("✕ Fix now", Tone::Bad),
        "medium" => ("⚠ Better to fix", Tone::Attention),
        "ok" => ("✓ Good", Tone::Good),
        _ => ("ℹ Good to know", Tone::Note),
    }
}

/// `(what the server calls it, a title without jargon, what to do about it)`. Titles of
/// `doctor.rs`. Without a fix here, the one of the server is used.
const PROBLEMS: [(&str, &str, &str); 22] = [
    (
        "The upstream uses a public address",
        "Attackers may reach your application directly",
        "Let the firewall of the application accept only the IP of this server, or use a private \
         network. Then try to open the address from another computer. It should not answer.",
    ),
    (
        "The upstream is also open to the network",
        "Your application also answers without protection",
        "Let the application listen on 127.0.0.1 only, or close its port in the firewall.",
    ),
    (
        "The domain points straight at the upstream",
        "The domain skips the protection",
        "Change the DNS of the domain, so that it points to this server.",
    ),
    (
        "Client IP headers can be forged",
        "Visitors can pretend to have another IP",
        "On the Connection tab of the application, keep only the addresses of the CDN or proxy \
         that is really in front of this server under \"Trusted proxies\".",
    ),
    (
        "There seems to be a proxy that is not trusted yet",
        "All visitors seem to have the same IP",
        "Add the addresses of your CDN or proxy under \"Trusted proxies\", on the Connection tab \
         of the application.",
    ),
    (
        "No HTTPS",
        "The connection is not encrypted",
        "Turn on HTTPS on the HTTPS tab of the application. A free certificate can be requested \
         for you.",
    ),
    (
        "HTTP is not redirected to HTTPS",
        "Visitors can stay on the unencrypted address",
        "Turn on \"Send visitors to HTTPS\" on the HTTPS tab of the application.",
    ),
    (
        "HSTS is not enabled",
        "Browsers do not remember to use HTTPS",
        "Turn on \"Browsers remember HTTPS\" on the HTTPS tab of the application, once HTTPS has \
         worked well for a while.",
    ),
    (
        "Certificate",
        "The certificate needs attention",
        "Look at what went wrong on the HTTPS tab of the application, or install another \
         certificate.",
    ),
    (
        "The upstream certificate is not verified",
        "Nobody checks if this is your real application",
        "On the Connection tab of the application, tell which authority signed its certificate, \
         and turn on \"Verify its certificate\".",
    ),
    (
        "Protection is off",
        "This application is not protected",
        "Turn protection on. Start with only recording if you are not sure.",
    ),
    (
        "Attacks are only recorded",
        "Attacks are recorded, but not blocked",
        "Look at \"Ready to block?\" under Protection, and then start to block.",
    ),
    (
        "Requests pass when inspection fails",
        "Requests get in when they cannot be checked",
        "Set \"When inspection fails\" to refuse the request, on the Detection tab of the \
         application.",
    ),
    (
        "No attack detectors are active",
        "Nothing looks for attacks",
        "",
    ),
    (
        "Exceptions expiring soon",
        "An exception ends soon",
        "Extend it under Activity, Exceptions, if real visitors still need it.",
    ),
    (
        "The panel sign-in page is open to every address",
        "Anyone can open the sign-in page of the panel",
        "",
    ),
    (
        "Upstream is not exposed",
        "No way around the protection was found",
        "",
    ),
    ("Client IP", "Visitors cannot fake their IP", ""),
    ("TLS", "HTTPS is set up well", ""),
    ("Mode", "Attacks are blocked", ""),
    ("Storage", "Events can be stored", ""),
    ("Remote access", "Opening the panel from elsewhere", ""),
];

/// The same problem in several applications is one problem with several places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub level: String,
    pub title: String,
    pub impact: String,
    pub fix: String,
    /// The application, or `None` for the whole server, and what was seen there.
    pub places: Vec<(Option<String>, String)>,
}

/// The most urgent first.
pub fn problems(findings: &[Finding]) -> Vec<Problem> {
    let mut all: Vec<Problem> = Vec::new();
    for finding in findings {
        let known = PROBLEMS.iter().find(|(name, ..)| *name == finding.title);
        let title = known.map_or(&*finding.title, |(_, title, _)| title);
        let fix = known.map_or("", |(.., fix)| fix);
        // What works has nothing to fix.
        let fix = if fix.is_empty() || finding.fix.is_empty() {
            &finding.fix
        } else {
            fix
        };
        let place = (finding.app.clone(), finding.evidence.clone());
        let same = |problem: &&mut Problem| {
            problem.level == finding.level
                && problem.title == title
                && problem.impact == finding.impact
                && problem.fix == fix
        };
        match all.iter_mut().find(same) {
            Some(problem) => problem.places.push(place),
            None => all.push(Problem {
                level: finding.level.clone(),
                title: title.into(),
                impact: finding.impact.clone(),
                fix: fix.into(),
                places: vec![place],
            }),
        }
    }
    all.sort_by_key(|problem| match &*problem.level {
        "critical" => 0,
        "medium" => 1,
        "ok" => 3,
        _ => 2,
    });
    all
}

/// `1 address`, `2 addresses`
pub fn count(number: u64, one: &str, many: &str) -> String {
    let name = if number == 1 { one } else { many };
    format!("{} {name}", crate::ui::number(number))
}

const TIMES: [(u64, &str, &str); 4] = [
    (86_400, "day", "days"),
    (3600, "hour", "hours"),
    (60, "minute", "minutes"),
    (1, "second", "seconds"),
];

/// `90 seconds`, `10 minutes`: the largest unit that says it exactly.
pub fn seconds(value: u64) -> String {
    let unit = TIMES
        .iter()
        .find(|(size, ..)| value >= *size && value.is_multiple_of(*size));
    match unit {
        Some((size, one, many)) => count(value / size, one, many),
        None => "0 seconds".into(),
    }
}

/// Also just a number, which is in the smallest unit.
fn amount(text: &str, unit: impl Fn(&str) -> Option<u64>) -> Option<u64> {
    let text = text.trim().replace(',', "");
    let end = text.find(|c: char| !c.is_ascii_digit());
    let (number, name) = text.split_at(end.unwrap_or(text.len()));
    let size = match name.trim() {
        "" => 1,
        name => unit(&name.to_lowercase())?,
    };
    number.parse::<u64>().ok()?.checked_mul(size)
}

pub fn read_seconds(text: &str) -> Result<u64, String> {
    let unit = |name: &str| match name {
        "s" | "sec" | "second" | "seconds" => Some(1),
        "m" | "min" | "minute" | "minutes" => Some(60),
        "h" | "hour" | "hours" => Some(3600),
        "d" | "day" | "days" => Some(86_400),
        _ => None,
    };
    amount(text, unit).ok_or_else(|| format!("\"{text}\" is not a time, such as 90s or 10 minutes"))
}

/// `64 KB`, when that is exact.
pub fn bytes(value: u64) -> String {
    const MB: u64 = 1024 * 1024;
    if value >= MB && value.is_multiple_of(MB) {
        format!("{} MB", value / MB)
    } else if value >= 1024 && value.is_multiple_of(1024) {
        format!("{} KB", value / 1024)
    } else {
        format!("{} bytes", crate::ui::number(value))
    }
}

pub fn read_bytes(text: &str) -> Result<u64, String> {
    let unit = |name: &str| match name {
        "b" | "byte" | "bytes" => Some(1),
        "k" | "kb" => Some(1024),
        "m" | "mb" => Some(1024 * 1024),
        "g" | "gb" => Some(1024 * 1024 * 1024),
        _ => None,
    };
    amount(text, unit).ok_or_else(|| format!("\"{text}\" is not a size, such as 64 KB or 10 MB"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_sizes_can_be_typed_the_way_they_are_shown() {
        for value in [0, 1, 45, 60, 90, 600, 3600, 5400, 86_400, 1_209_600] {
            assert_eq!(read_seconds(&seconds(value)), Ok(value));
        }
        for value in [0, 1, 1000, 1024, 65_536, 1_048_576, 1_048_577] {
            assert_eq!(read_bytes(&bytes(value)), Ok(value));
        }
        assert_eq!(seconds(600), "10 minutes");
        assert_eq!(seconds(90), "90 seconds");
        assert_eq!(bytes(10 * 1024 * 1024), "10 MB");
        // Plain numbers still work.
        assert_eq!(read_seconds("900"), Ok(900));
        assert_eq!(read_bytes("1,048,576"), Ok(1_048_576));
        for wrong in ["", "seven", "-1", "5 weeks", "1.5 h"] {
            assert!(read_seconds(wrong).is_err(), "{wrong}");
        }
        assert!(read_seconds("99999999999999999999").is_err());
        assert!(read_bytes("99999999999999 GB").is_err());
    }

    #[test]
    fn says_what_was_found_and_where() {
        let titles = Titles::default();
        assert_eq!(titles.of("rate:api"), "Too many requests");
        assert_eq!(titles.of("access-country"), "Country not allowed");
        assert_eq!(titles.of("mine-001"), "mine-001");
        assert_eq!(place("body:note"), "the \"note\" field");
        assert_eq!(place("path"), "the page address");
        assert_eq!(setting_of("login:admin"), Some(Setting::Limits));
        assert_eq!(setting_of("sqli-001"), None);
        assert_eq!(did("login", "denied"), "could not sign in");
        assert_eq!(did("something.new", "ok"), "something.new");
    }

    #[test]
    fn describes_what_a_token_may_do() {
        let names = ["events:read", "events:write", "replay", "new:thing"];
        let text = scopes(&names.map(Into::into));
        assert_eq!(text, "Events (view and change), Try a change, new:thing");
    }

    #[test]
    fn one_problem_in_two_applications_is_one_problem() {
        let finding = |level: &str, app: &str, title: &str| Finding {
            level: level.into(),
            app: Some(app.into()),
            title: title.into(),
            evidence: String::new(),
            impact: String::new(),
            fix: "config".into(),
        };
        let found = problems(&[
            finding("medium", "a", "No HTTPS"),
            finding("critical", "a", "Something new"),
            finding("medium", "b", "No HTTPS"),
        ]);
        assert_eq!(found.len(), 2);
        assert_eq!(
            (&*found[0].title, &*found[0].fix),
            ("Something new", "config")
        );
        assert_eq!(found[1].title, "The connection is not encrypted");
        assert_eq!(found[1].places.len(), 2);
    }
}
