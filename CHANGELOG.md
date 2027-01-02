# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Added

- Live traffic, a page of its own in the web panel ([how](docs/tutorial/web/live-traffic.md)): a world map and a list of each request while it happens, with its result, country, address, and kind of attack. Optional sounds, and a warning with an alarm for dangerous attacks, with conditions that you choose. Off until an admin turns on `live_traffic`.
- Links with which someone without an account can watch the live traffic. Only admins can make them, with a code from their authenticator app. A link works for 7 days at most and on one device, and IP addresses can be hidden or shortened. Make one in the web panel, in the TUI, or with `rakitra-waf share`.
- Older versions refuse a configuration with `live_traffic`. Remove it before you go back to one.

## [1.3.0] - 2027-01-01

Manage DNS at eleven providers, get certificates through DNS, and open the web panel in a VPN without a domain or with your own certificate.

### Added

- The web panel opens by IP inside of a VPN, without a domain or a certificate: `rakitra-waf panel vpn open`, or Server, Remote access in the web panel and the TUI ([how](docs/installation/private-or-public.md#panel-only-in-the-vpn)). It is refused for public addresses. Older versions do not know the new section `admin.vpn`, so close it before you go back to one.
- Your own certificate for the panel: upload it in the web panel, in the TUI, or with `panel open --certificate --key`. Rakitra WAF says when browsers will not trust it.
- `panel status`, the web panel, and the TUI show why Let's Encrypt gave no certificate, and when it is tried again.
- Manage DNS in the new menu DNS Provider, in the TUI, and with `rakitra-waf dns` ([how](docs/tutorial/web/dns.md)): records, import and export, DNSSEC, and at Cloudflare the proxy and CNAME flattening. It works with Alibaba Cloud DNS, AWS Route 53, Azure DNS, Cloudflare, DigitalOcean, Hetzner, Infomaniak, OVHcloud, Porkbun, Spaceship, and Tencent Cloud DNS, each with [its own form](docs/tutorial/web/dns.md#connect-a-provider). New permissions `dns:read` and `dns:write`, only for admins.
- New applications get their DNS records automatically when a DNS provider is connected. When a domain leads somewhere else, you see it and choose whether to replace the record. The same for domains that you add to an application later. Also for the panel, publicly or only in the VPN.
- Applications behind Cloudflare trust its addresses without a list to copy. You are told when Cloudflare has new ones.
- Certificates from Let's Encrypt through DNS (`acme.challenge`), also for names that only lead into a VPN, and for `*.example.com`. Applications can now have such domains.
- The security check looks at DNS: domains that do not lead here, records that show the address of the server, and credentials that do not work. Notifications tell when a certificate could not be renewed.
- Older versions refuse a configuration with `dns`, `acme.challenge`, or a domain with `*`. Remove them before you go back to one.
- Documentation: a Go example on the page about [the visitor's address](docs/configuration/visitor-information.md#go), by [@hamim7xa-eng](https://github.com/hamim7xa-eng) (#52).

### Changed

- In the TUI, `6` opens DNS, and Settings moved to `7`.
- `panel open` keeps the present certificate unless you choose another one. Before, it went back to Let's Encrypt each time. `--acme` or `--accept-terms` choose Let's Encrypt.
- When Let's Encrypt says that there were too many orders, the next attempt waits until it accepts them again. New names do not wait for an old failure.
- Whoever opens the panel for everyone has to agree to exactly that.

## [1.2.1] - 2026-12-31

Documentation for private access, updates, and certain versions. The program works the same as 1.2.0.

### Added

- Documentation: [Private or public access](docs/installation/private-or-public.md) for a panel or an application that only a VPN can open, and a [list of releases](docs/releases.md). Every page about installing now also shows how to update and how to install a certain version.

## [1.2.0] - 2026-12-31

The web panel works behind Cloudflare and other CDNs, and a Quick start shows every step from an empty server to a protected website.

### Added

- The web panel works behind Cloudflare and any other CDN or proxy, so that DNS does not show the address of your server. `panel open` has `--trusted-proxy`, `--client-ip-header`, and `--direct`, and the web panel and the TUI have the same fields ([how](docs/installation/cdn.md)).
- `--trusted-proxy` for `app add` and `app set` takes a list as the provider publishes it.
- Documentation: a [Quick start](docs/installation/quick-start.md) from an empty server to a protected website, and [Behind a CDN or proxy](docs/installation/cdn.md).

### Changed

- Until the first certificate from Let's Encrypt is there, an application answers over HTTPS with a temporary certificate that the server made. Before, a CDN that only uses HTTPS could not connect.
- The security check no longer warns about networks as large as those of Cloudflare.

### Fixed

- Let's Encrypt can check a domain when a CDN in front sends all requests on to HTTPS.

## [1.1.0] - 2026-12-31

The web panel opens on your own domain without a port or a restart, and the QR code for your phone can be scanned.

### Changed

- The web panel, the CLI, and the TUI for other computers now use the same port as your applications: `https://waf.example.com` instead of `https://waf.example.com:9443`. `panel open` and `panel close` work at once, without a restart. A panel that is already open on port 9443 stays there until you run `panel open` with `--listen 0.0.0.0:443`.
- Someone whose address is not in `--allow` now sees a page with that address, instead of nothing.

### Fixed

- `rakitra-waf init` shows a QR code that can be scanned. In some terminals it was cut into pieces.

## [1.0.2] - 2026-12-30

A website with the documentation, and a better page for visitors who were blocked.

### Added

- [waf.rakitra.app](https://waf.rakitra.app) is now a full website: a landing page, and the [documentation](https://waf.rakitra.app/docs/) with search, a menu, and a dark mode.

### Changed

- The [block page](docs/configuration/apps.md#block-page) has a new design for phones, tablets, and computers. It shows the time and the website next to the block ID, says what a visitor can do, and has buttons to copy the ID, contact you, and go back. Your own title, message, contact, logo, and HTML work as before.
- Merging a release into `main` now makes the tag, checks the files, and publishes them without more steps ([how](docs/development/releasing.md#make-a-release)).

## [1.0.1] - 2026-12-30

Documentation and a newer Rust. The program works the same as 1.0.0.

### Added

- Documentation: [what your application knows about a visitor](docs/configuration/visitor-information.md), such as the IP address, with examples for web servers and frameworks.
- [SPONSORS.md](SPONSORS.md) says what the money of sponsors is for.

### Changed

- The [security policy](SECURITY.md) gives us twice as much time to answer a report.
- Built with Rust 1.100.1.
- `cargo xtask release-check` also finds files that have another version of the program or of Rust.

### Fixed

- A release that failed halfway can run again, without cleaning up by hand.

## [1.0.0] - 2026-12-30

The first release. It is new, and has not run for a long time on real servers yet, so start in detect mode.

### Added

- A smaller image: a download of 25 MB instead of 40 MB, without a C library.
- Install with one line: `curl -fsSL https://waf.rakitra.app/install.sh | sudo sh`. There are signed package repositories for `apt`, `dnf`, and `apk`, a new package for Alpine, an image at `ghcr.io/rakitra-apps/rakitra-waf`, and a Helm chart at `ghcr.io/rakitra-apps/charts`.
- `rakitra-waf panel open waf.example.com` opens the web panel on your own domain, with a certificate from Let's Encrypt (`admin.remote.acme`). `panel status` and `panel close` belong to it. The same is in the web panel and the TUI, under Server, Remote access.
- "Load the file again" in the web panel, under Settings, Configuration, after someone changed the file on the server.
- Every package and the Docker image contain `THIRD-PARTY-LICENSES.txt`, with the licenses of all libraries and fonts that are part of the program.
- A [security policy](SECURITY.md) with response times and what counts, a page to [get help](SUPPORT.md), the [governance](GOVERNANCE.md) of the project, and a [roadmap](ROADMAP.md).
- New [documentation](docs/README.md) in the repository: background, installation, configuration, the HTTP API, development, and troubleshooting. Its tutorials explain every function of the command line, the TUI, and the web panel, with examples. It replaces the user guide.
- The web panel and its reports in Indonesian, Chinese, Russian, and Hindi, next to English. The language of reports is a choice of its own (Settings, Language and time). The command line, the TUI, and the documentation stay in English.
- Times in the panel, command line, TUI, and reports are in the time zone of the person who reads them. Choose another one in the panel, or with `--time-zone` or `RAKITRA_WAF_TIME_ZONE`. The server, its data, JSON output, and the API stay in UTC.
- The menu of the panel can be made narrow, and shows the version at the bottom. The conversations of the AI chat are now on the right, and closed at first.
- AI chat: ask in your own words what happened, such as "Which attacks were not blocked today?". It has its own menu in the panel, is under Activity in the TUI, and works with `rakitra-waf chat`. It looks things up, shows every look, and points to facts. It cannot change anything, only sees what you may see, and only you can read your conversations. It uses the company and key of the AI Advisor, and is off until an administrator turns it on. Tokens can get the right `advisor:chat`. No real model was measured yet. The database is upgraded.
- Incidents: suspicious requests of one visitor are put together, so that you see how far an attack went, from looking around to leaking data. Under Activity in the panel and TUI, and with `rakitra-waf incident list` and `incident show`. They are made with fixed rules, without AI, and never block anything by themselves. The database is upgraded, and events from before the upgrade are included.
- Reports of an incident as PDF, HTML, or Markdown, in plain words, with what to do now (`rakitra-waf incident report ID --output report.pdf`).
- `--incident` for `events list` and `events export`.
- AI Advisor: "Was this a real visitor?" on an event and in "Blocked by mistake?". A language model of OpenAI, Anthropic, Google Cloud, or DeepSeek explains what it thinks, with your own API key. It is off by default, sensitive data is masked before it leaves the server, and it cannot change anything. `deepseek-flash` was measured with made-up cases ([results](docs/development/testing.md#ai-advisor)). The database is upgraded, and a copy of the old one is kept.
- "What should I do first?" on Home and the security check, with `rakitra-waf advisor next`, and with `i` in the TUI. The AI Advisor puts open tasks in order and says why. Rakitra WAF makes the list of tasks and decides what is urgent.
- "Can this rule start to block?" on "Ready to block?", with `rakitra-waf advisor ready RULE` or `--app NAME`, and with `i` in the TUI. The AI Advisor reads what a rule found and says whether real visitors would be stopped. It can only be more careful than the page itself.
- The AI Advisor on the command line (`rakitra-waf advisor event ID`, and `status`, `set`, `test`, `helped`, and `off`) and in the TUI (`i` on an event, and a tab under Settings).
- `cargo xtask advisor` measures a model with made-up cases and, with `--question next` or `--question ready`, made-up servers or rules.
- `rakitra-waf advisor event ID --show-facts` and `advisor next --show-facts`: the facts that the AI Advisor uses, with everything sensitive masked. Nothing is sent. Tokens can get the right `advisor:ask`.
- People who may only use some applications: `user invite --app`, `user role --app` and `--all-apps`, and "Change access" in the panel and TUI. The database is upgraded, and a copy of the old one is kept.
- Standard mode: a controller that sends the configuration to nodes over gRPC with mTLS (`cluster`), and PostgreSQL instead of SQLite (`storage.postgres_file`). Nodes keep serving when the controller or database is down.
- Shared rate limits through Redis or Valkey (`shared_limits`).
- WebAssembly rule plugins with memory and instruction limits (`plugins`).
- TCP observation with eBPF on Linux (`ebpf`). The installed service needs `CAP_BPF` and `CAP_PERFMON` for it, and keeps running without it when they are missing.
- A Helm chart (gateway and sidecar) and an Ingress and Gateway API controller (`kubernetes`). A stopped pod keeps serving while the cluster removes it (Kubernetes 1.30 or newer).
- `tests/load.sh`, `tests/k8s/e2e.sh`, and `tests/k8s/external.sh` to measure delay and try Kubernetes.
- The `cluster` command and a Cluster page in the panel.
- OWASP CRS and ModSecurity rules through `rule_sets`, with paranoia level, score threshold, and a report of unsupported lines. An exception can target a single rule number, such as `crs:942100`.
- GraphQL query limits, gRPC and WebSocket message inspection, and rejection of gRPC methods that are not in the descriptor.
- API schema learning from successful requests, approval, and OpenAPI validation.
- Signed virtual patch packages and threat address feeds through `feeds`. A patch never installs itself.
- An "API protection" page, under Protection, that explains when it is needed, shows what was learned as a list, and leads from learning to blocking. The approved list can be read again through `GET /api/v1/apps/{name}/schema/approved`.
- The `rule-set`, `feed`, and `schema` commands, with screens in the web panel and TUI.
- HTTP proxy per domain.
- Inspection of path, query, headers, cookies, and body (form, JSON, XML, multipart, gzip), with layered decoding and limits on size, depth, memory, and time.
- Detection of SQL and NoSQL injection, XSS, command execution, SSRF, XXE, LDAP, XPath, CRLF, webshells, and dangerous uploads.
- Custom rules and virtual patches with `when`, and a different mode per endpoint.
- Allow and deny lists for IPs, CIDRs, countries, and ASNs. You provide the GeoIP database.
- Response inspection for credentials, stack traces, and database errors.
- Inspection of values inside values, such as JSON or Base64 inside parameters and path segments, up to three layers.
- `cargo xtask dataset` and `bench`, plus `tests/measure.sh`, to measure detection and inspection time.
- Path traversal rules, block and detect modes, and a score with a threshold per application.
- Requests are rejected when the inspection engine fails (fail closed), configurable per application.
- HTTPS with your own certificate or automatic ones through ACME, HTTP/2, minimum TLS version, redirect from HTTP, and HSTS.
- Rejection of requests with an ambiguous length (request smuggling).
- Weights, least connections, IP hash, backup upstreams, health checks, and periodic DNS refresh.
- HTTPS and HTTP/2 to upstreams, with certificate verification.
- Client IP from trusted proxies. Forwarding headers sent by clients are removed.
- WebSocket forwarding, which can be turned off per application.
- `rakitra-waf reload` applies the configuration without dropping connections, and `rakitra-waf app list` shows upstream and certificate state.
- Access log with secret values masked.
- HTML and JSON block pages with an ID.
- The `rakitra-waf run`, `status`, `config check`, and `completions` commands.
- SQLite storage for events, recorded requests, exceptions, and configuration history, with size and retention limits. Secrets are masked before they are stored.
- `rakitra-waf replay` tries a configuration on recorded requests without sending them to the application.
- `rakitra-waf config apply`, `history`, `show`, `diff`, and `rollback`. Changes that loosen protection need approval.
- `rakitra-waf events` to search, follow, and explain blocked requests.
- `rakitra-waf false-positive` and `exception`. Every exception has a scope, owner, reason, and expiry.
- `rakitra-waf readiness` suggests rules that are ready to block, and `rakitra-waf doctor` looks for ways around the protection.
- Accounts with passwords (Argon2id), required MFA, backup codes, and the `viewer`, `operator`, and `admin` roles. There is no default password: the first administrator is created with `rakitra-waf init`.
- API tokens with limited rights, applications, and lifetime.
- An audit log that cannot be changed through the panel, CLI, or API, with `storage.audit_days` retention.
- The `rakitra-waf init`, `user`, `token`, and `audit` commands.
- Add, change, duplicate, and delete applications from the panel or with `rakitra-waf app`. Comments in the configuration file are kept.
- Operators can change an application's mode. Protection can only be turned off temporarily, with a reason, and turns back on by itself.
- Rules and virtual patches can be added, tried on a made-up request, changed, and deleted from the panel or with `rakitra-waf rule`. A rule can have a `note` and a last valid day (`expires`).
- IP, country, and ASN lists can be changed from the panel or with `rakitra-waf access`, with a reason, expiry, CSV import, and an impact estimate. GeoIP databases can be uploaded.
- An add-application wizard with an upstream connection test and WordPress, Laravel, API, and general site profiles. In the CLI: `app probe`, `app add --profile`, and `app check`.
- Application check: verifies DNS, then opens the application through the proxy once with a harmless sample attack.
- Certificates can be uploaded from the panel and CLI, and ACME can be turned on without editing the file.
- A block page per application: title, message, contact, logo, HTTP status, and your own HTML and JSON, with a preview in the panel.
- A replay screen in the panel, with progress, cancel, sample requests, and a button to turn the rule on.
- A home page with the state of every application, request and block counts, latency, things to do, and top attacks.
- A country filter for events (panel, `--country`, and TUI). Countries on the map and in the statistics lead to their attacks, and a country can be blocked from there after its effect was shown.
- New activity pages in the panel. Events are described in words and not by rule ID. False positives became one question for each group, with what the visitor sent. Exceptions show what gets through, until when, and how often it was needed. An event that matched in several places can now get an exception in the panel.
- New application pages in the panel: a list with search, a wizard that explains each choice, and clearer settings with switches, tags, and units such as minutes and MB.
- Extra rules for Symfony, CodeIgniter, plain PHP, Joomla, Drupal, Magento, Next.js, Node.js, Python, Ruby on Rails, Spring Boot, and ASP.NET. The wizard has a search for technologies instead of four types, choosing one is optional, and the application test suggests one when it recognizes the application. `app probe` shows it too.
- A new home page in the panel: a world map of where requests and attacks come from, visitors, unique and attacking IPs, requests per second, the latest attacks, response status, popular pages, referring sites, browsers, and operating systems. The database moves to schema 6; a SQLite database is copied first.
- Statistics per application from 1 hour to 90 days, with categories, countries, IPs, paths, and rule performance. They can be followed every second and downloaded as CSV or JSON. In the CLI: `rakitra-waf stats`.
- Events can be searched by attack category.
- Deleting an application also deletes the rules that exist only for it.
- A web panel with sign-in: applications, rules, IP lists, events, false positives, exceptions, readiness, doctor, configuration, users, tokens, and audit log. Light, dark, and follow-system themes.
- The `rakitra-waf tui` terminal interface: home, applications and wizard, live events, false positives, exceptions, rules, IP and region lists, replay, statistics, doctor, configuration, accounts, and audit log. Works on an 80x24 terminal and supports `NO_COLOR`.
- Remote access over TLS (`admin.remote`) for the panel, CLI, and TUI, closed by default. It can be limited by address. The certificate comes from a file, reread when renewed, or is made by the server and identified by a fingerprint.
- `rakitra-waf login` and `logout`, and `--server` on every command. Programs use a token.
- Prometheus metrics on their own address (`metrics`), with a token if needed: requests, blocks, matched rules, latency, upstreams, and certificates. Also through `rakitra-waf metrics show`.
- Notifications to Telegram, Discord, and webhooks for block spikes, upstreams going down, certificates, and, if asked, every block, with a pause between messages. Recent notices also appear under the bell in the panel.
- New protection pages in the panel: what every rule stops in one sentence, examples to start a rule from, which rules are ready to block and which may have matched real visitors, and the effect of a change in words. The arrow of selection lists has the same space as the text.
- New server and settings pages in the panel. Each starts with its answer, such as when the newest backup was made. The security check (was "Doctor") puts the same problem of several applications together and leads to the setting. A configuration version shows what changed since the one before, token permissions are chosen in words, and the audit log reads as sentences and can be filtered by time.
- Fixed: "+ Virtual patch" in the panel opened a rule that does not exist.
- Events and audit log to a SIEM over syslog (RFC 5424) with TLS, TCP, or UDP, as JSON or CEF. They queue in memory while the syslog server is down.
- Retention of events, recordings, and the audit log, sampling, disk limit, and extra masked names can be set from the panel, CLI, TUI, and API. Lowering a limit shows how much data will be deleted and needs approval.
- Export of all matching events and audit entries as JSON Lines, streamed from the server and recorded in the audit log.
- Encrypted backups (AES-256-GCM, key from a passphrase) of the configuration, database, and key files, made from the panel, CLI, TUI, or API, also on a daily or weekly schedule.
- A restore is checked first and applied when the service restarts. Existing files are moved aside, not deleted. `rakitra-waf restore` restores a backup file while the service is stopped, for example on a new server.
- The web panel uses the official Rakitra WAF logo and favicon for light and dark themes.
- Signed updates (ECDSA P-256) from a release source or an uploaded package, through the panel, CLI, TUI, and API. `root` installs them when the service restarts, after checking the signature again, and the previous program can be restored with `rakitra-waf update rollback`.
- A database from an older version is copied to `<database>.before-schema-N` before it is changed.
- `.deb` and `.rpm` packages with a systemd service, built with the `packages` target in `deploy/docker/Dockerfile`.
- In the TUI: a custom date range and JSON export in statistics, a block page preview written to an HTML file, and application duplication.
- `doctor` and `config check` warn when no attack detector is on, and the configuration shipped in the packages now includes the detectors.
- An offline package with a static (musl) program, `install.sh`, and a CycloneDX SBOM.
- A release workflow that signs files with `cosign`.
- Request limits per application (`rate_limits`) by IP or header, with a `detect` mode for simulation.
- Brute force protection for logins (`login_protection`): a temporary lock per IP and username after too many failures. Locked entries can be listed and unlocked.
- Proof of work challenge, with CAPTCHA (Turnstile, hCaptcha, reCAPTCHA) as an option.
- Behavior detection (scanning and error spikes), a waiting room, and anti-replay.
- An access gate in front of applications: shared password, OIDC, or LDAP.
- Dynamic protection for HTML and JavaScript, off by default.
- Limits and logins, Bots, and Sign-in gate settings in the panel and TUI, and `app locks` and `app unlock` in the CLI.
- Release gate: version 1.0.0 is refused while any business requirement item is unfinished.
- Rust 1.100 as the minimum version.

### Fixed

- The TUI ends normally when its window is closed. It crashed before.
- The columns of `status`, `app list`, `events show`, `incident show`, `stats`, `metrics status`, `syslog status`, and `cluster status` are in line.
- `completions`, `schema show`, and `rule-set check` no longer crash when only a part of their output is read, as with `| head`.
- The backup list in the TUI shows the whole time zone, and the list of keys on Statistics, Rules has `r`.
- Clearer messages: some were partly in Indonesian, a failed connection gave its reason twice, and `rule-set list` said nothing when there are none. The panel now translates a wrong IP, country, or network.
- Answers of the AI Advisor about rules and applications lost what they were about at every restart, because two upgrades of the SQLite database ran again each time.
- People who may read answers of the AI Advisor but not ask saw every task of "What should I do first?" as "Done".
- On macOS, connections to other services, such as notifications and the AI Advisor, failed because the certificates of the system were not found.
- The page of an event did not open when a rule matched the very beginning of a long value.
- A request with quotes that do not belong together, such as `\"a"`, made masking fail. The events that waited to be stored at that moment were lost.
- The message about an event told people with some applications that it exists in another one.
- Attacks disguised with long numeric HTML entities (`&#000000060;`) are now recognized.
- CRS rules inspect multipart bodies with `\n` line endings, entities, CDATA, and XML attributes, load three rules that were rejected before, and count repeated parameters.
- GraphQL: cyclic fragments and queries in the URL of a POST request no longer get through.
- The OIDC email list accepts only addresses with `email_verified` set to true. Providers that do not send it (such as Azure AD) cannot be used with an email list.
- Kubernetes controller: a newer object can no longer take over a host, and cross-namespace routes work only when the listener allows them.
- The Helm chart includes the built-in detection rules.
- Nodes delete rule files that the controller no longer sends.
- Statistics work on PostgreSQL.
- GraphQL page sizes sent in variables count toward the complexity limit.
- A Servers screen in the TUI.
- The TUI has the same menus, page names, and texts as the web panel, says on each page what it is for, and has its own API protection page. The number keys are now `1` to `6`; the old names still work in the command palette.
