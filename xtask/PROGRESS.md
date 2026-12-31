# Rakitra WAF progress

As of January 1, 2027. Start here when picking the work back up.

Other documents: [business requirements](BUSINESS-REQUIREMENTS.md) (what is being built), [feature status](features.toml), the [documentation](../docs/README.md) (how to install, use, and develop it), and the [changelog](../CHANGELOG.md). The plans and wireframes of finished work are in the Git history before December 30, 2026.

## In short

Rakitra WAF is a gatekeeper for websites: it inspects every visitor and turns away the ones that are attacking.

**Version 1.0 is released (December 30, 2026).** It is new, and has not run for a long time on real servers yet.

Two problems from a first real server are repaired (December 30, 2026), for version 1.1.0. The QR code of `rakitra-waf init` was cut into pieces in some terminals, so it is now drawn with colors instead of characters where possible. The panel for other computers no longer needs port 9443 or a restart: the proxy recognizes it by its domain on port 443. All Rust tests (3 were skipped: Let's Encrypt, shared limits, and eBPF) and 99 web tests passed on macOS. The scanner of macOS read the QR code in both sizes, and the panel was opened over HTTP/2 at the address of the proxy with `curl`. Not tried: a phone, a real browser, and the first real server itself.

The panel now works behind Cloudflare and other CDNs (December 31, 2026), for version 1.2.0. It learns the address of the visitor from the CDN, as applications already did, and Let's Encrypt also works when the CDN sends everything to HTTPS. There are two new pages in the documentation: Quick start, and Behind a CDN or proxy. It was tested with requests like those of a CDN, not with a real one yet.

DNS and new ways to the panel are built (January 1, 2027), for version 1.3.0, in the panel, the TUI, the command line, and the API:

1. The panel in a VPN without HTTPS, your own certificate for the panel, and clear messages about Let's Encrypt.
2. A menu DNS Provider, with the pages Records, Provider, and Addresses: all records, the proxy, import and export, DNSSEC, and CNAME flattening.
3. DNS records for new applications and for the panel. When a domain leads elsewhere, a person decides.
4. Certificates from Let's Encrypt through DNS, also for names that only lead into a VPN and for `*.example.com`.
5. Also: new addresses of Cloudflare are noticed, the security check looks at DNS, and people are told when a certificate cannot be renewed.

All 654 Rust tests that can run on macOS passed, 3 of them with the test server of Let's Encrypt, and 109 web tests. 37 pages of the panel were checked in a browser. **No real DNS provider was used yet**, only pretend ones that check the signature and the format of each request, and neither was a real VPN. Not tried: PostgreSQL, shared limits, and `cargo deny`, which is not installed here. No native speaker has read the new translations.

The first look of the owner led to two stages:

- **Stage 1 (built):** DNS is a menu of its own, with three pages instead of two tabs in Server, a new design, and new texts in all languages. In the TUI it is `6`, and Settings is `7`.
- **Stage 2 (built):** ten more providers: AWS Route 53, Porkbun, Infomaniak, OVHcloud, DigitalOcean, Azure DNS, Alibaba Cloud DNS, Tencent Cloud DNS, Spaceship, and Hetzner DNS. Not Namecheap for now. Every provider has its own form, connection test, and format of records. What a provider cannot do, such as the proxy, is not shown. The panel has the real logo of each provider, as files of its own ([sources](../docs/license.md#parts-made-by-others)). The wizard for a new application asks about a proxy only once, and a domain that is added to an application shows where it leads before saving.

Not found in the documentation of the providers, so check it with a real account: how long a comment may be at Porkbun, Hetzner, Azure, Alibaba, and Tencent, the smallest TTL of Infomaniak, how Infomaniak names the domain itself, the name servers of Spaceship, and the names of some menus in the steps. Alibaba has no HTTPS and SVCB records here for the same reason.

Also open: with a token for one test domain, try the records, a proxied application, and a certificate through DNS on the development server.

The whole project is now in English, and work follows [gitflow](../CONTRIBUTING.md).

There is now a [website](../docs/development/website.md) in `website/` (December 30, 2026), not published yet: a landing page with a moving world map of blocked and normal requests, and the documentation, made from `docs/`, in the layout of the Cloudflare documentation with our own colors and logo. It will replace the simple page at `https://waf.rakitra.app` with the next release. All links in its 113 pages work. In a headless browser, seven pages were checked at four widths, light and dark, for contrast, names for screen readers, and requests to other servers. The Tab key was tried on the narrowest and the widest. The search, the menu on a phone, the copy buttons, and the pause button work. Not tried: a real phone, Safari and Firefox, a screen reader, and the workflow that puts the website together with the package repositories, which only runs on GitHub.

The page that a blocked visitor sees has a new design (December 30, 2026). It shows the block ID, the time, the website, and how to reach the owner, and says what a visitor can do. It does not name the rule, loads nothing from elsewhere, and is about 5 KB. In a headless browser, sample attacks through a real proxy were checked at four widths, light and dark, for contrast and size, and the buttons were tried. Its fixed words are only in English. Not tried: a real phone. The pages of the browser check, the sign-in gate, and the waiting room keep their simple look.

The sign-in screen has a new design, new text, and a lighter animation that starts by itself and can be paused (December 29, 2026). In a 4-second recording the browser did not repaint or lay out the page once. Its web checks, 33 web tests, and build passed, and it was looked at in a headless browser against a stand-in server, not the real one.

The setup wizard now has the same look (December 29, 2026): the steps on the left, one short form at a time on the right, copy buttons, password rules that tick off while typing, a way back to correct mistakes, and a warning before leaving without saving the recovery codes. Its web checks, 33 web tests, and build passed. The first account was created from start to finish on a real server in a headless browser, and an invitation was opened up to its second step. Scanning the QR code with a real phone has not been tried.

The home page is now a full dashboard (December 29, 2026): a world map of where requests and attacks come from, live requests per second, the latest attacks, visitors, unique IPs, response status, popular pages, referring sites, browsers, and operating systems. The server counts these since this change, so older days have no such numbers. The map needs a country database, which each user installs. It was checked in a headless browser with test traffic through a real proxy and a made-up country database. The PostgreSQL upgrade to schema 6 has not been run, and the full speed test has not been repeated. All server tests passed on macOS except one in code this change did not touch: `probe::tests::tells_what_is_wrong` listens on 127.0.0.1 but connects to `localhost`, which is `::1` there.

The application pages have a new design and new text (December 29, 2026): a list with search, an add wizard that explains every choice, and settings in named sections that say what they are for. Domains are tags, on/off settings are switches, and durations and sizes use minutes, hours, KB, and MB. The web checks, 38 web tests, and build passed. The wizard was completed on a real server in a headless browser, and every section was looked at there. Certificates from Let's Encrypt and the sign-in methods were not tried again.

The wizard no longer asks for one of four types (December 29, 2026). It asks what the application is built with, which is optional, with a search over common technologies. There are 12 new sets of extra rules, for example for Spring Boot, Joomla, and Next.js, and the old profile names still work. The application test suggests a technology when it recognizes one from the answer. All 391 Rust tests and 39 web tests passed. The wizard was completed in a headless browser with a small test application that sends Laravel's cookies. The new rules and the recognition were tested with sample requests and answers, not yet with real installations of each technology.

Events can be filtered by country (December 29, 2026), in the panel, the command line, and the TUI. A country on the map or in the statistics leads to its attacks, and can be blocked from there after its effect was shown. All 391 Rust tests and 40 web tests passed. On a running server with made-up country data, blocking a country, allowing only one country, and a rule for one path were tried with requests from a listed, another, and an unknown country. A real country database was not tried.

The activity pages have a new design and new text (December 29, 2026): events, event detail, false positives (now called "Blocked by mistake?"), and exceptions. The server did not change. The web checks and 45 web tests passed. In a headless browser on a running server, an exception was made from a false positive, and the pages were looked at on a wide and a narrow screen and in dark mode. The TUI and the command line still say "false positive".

The protection pages have a new design and new text (December 29, 2026): rules, the rule editor, IPs and countries, "Ready to block?" (was "Blocking readiness"), "Try a change" (was "Replay"), "Rule packages" (was "CRS, patches, and feeds"), and AI suggestions. Rules and "Ready to block?" now say which rules may have matched real visitors. The arrow of every selection list moved away from the edge. Two old mistakes were fixed: the button for a virtual patch opened a rule that does not exist, and the language model was asked to answer in Indonesian. The web checks, 50 web tests, and 391 Rust tests passed. All pages were looked at in a headless browser on a running server, on a wide and a narrow screen, some also in dark mode. The feeds and the language model there were stand-ins, not real services. The TUI and the command line keep the old names.

The server and settings pages have a new design and new text (December 29, 2026). Four pages have new names: "Security check" (was "Doctor"), "Servers" (was "Cluster"), "Monitoring" (was "Metrics"), and "Notifications" (was "Notifications and SIEM"). Each page starts with its answer, for example "The newest backup is from yesterday". New: the same problem in several applications is one card with links to the setting, a configuration version shows what changed since the one before, permissions of a token are chosen in words, and the audit log reads as sentences. The server did not change. Three Indonesian labels in the panel and three in the TUI became English. The web checks, 61 web tests, and 391 Rust tests passed. All pages were looked at in a headless browser on a running server, on a wide and a narrow screen, two also in dark mode. There, the monitoring port was changed, test messages were sent to stand-in programs, and a restore was prepared and cancelled. Pages with several servers and with an available update were only tested with made-up answers. Real Telegram, Discord, Prometheus, and SIEM were not tried. The TUI and the command line keep the old names.

The API page has a new design and new text (December 29, 2026), and is now called "API protection". It is no longer a menu of its own but a page under Protection. It says who needs it, and shows for each application which of three steps it is at: learn, check the list, guard. The learned addresses are a list with tick boxes instead of raw JSON, and an OpenAPI file can be uploaded. The server got one new address, to read the approved list again. The web checks, 65 web tests, and 392 Rust tests passed (2 were skipped). In a headless browser on a running server, a list was learned, approved, and used to block: an unknown address got 403 and a known one 200. The pages were looked at on a wide and a narrow screen and in dark mode. Uploading a file was not tried in a browser, and no real API was used. The TUI and the command line still say "schema".

The terminal interface now matches the web panel (December 29, 2026): the same six menus, page names, and texts, with a line on each page that says what it is for. Backup, updates, notifications, and the other settings are tabs instead of a separate list, API protection has its own page with a list to tick, and the home page also shows the latest attacks in a high terminal. Several old mistakes were found and repaired: the last tab of an application stopped the program, and a rate limit, the period of a replay, and the period of the audit log could not be set. The pages were looked at in a terminal of 80x24 on a running demo server. All 403 Rust tests (2 were skipped, as usual) and 65 web tests passed. It was not tried by people who do not know the program yet.

AI rule suggestions were removed (December 29, 2026): the page, the `suggest` command, the API, and the `ai` section of the configuration. An AI Advisor takes its place. It is described in a plan. All 402 Rust tests (2 were skipped, as usual) and 65 web tests passed after the removal.

People can now be limited to some applications (December 29, 2026), in the panel, the command line, and the TUI. Viewers and operators have all applications or only the chosen ones; an admin always has all. With only some, they do not see the others or their number, and cannot open pages about the whole server. The database gets a new version, and a copy of the old one is kept. All 405 Rust tests (2 were skipped, as usual) and 66 web tests passed. The backup test of the TUI failed once while the web panel was built at the same time, and passed in every run after that. The pages were looked at in a headless browser as an admin and as an operator with two applications. PostgreSQL was not tried with the new version.

The AI Advisor plan was changed (December 29, 2026): only official providers with the user's own API key, no model on your own server, only data that the person who asks may see, and masking that cannot be turned off. The terms of the providers were read again on that day, when stage 2 was built.

Stage 1 of the AI Advisor is built (December 29, 2026): the fixed list of 16 questions that a language model may ask later, the rights of the person checked before each one, and masking that new code cannot skip. In this stage no model is asked. `rakitra-waf advisor event ID --show-facts` and `advisor next --show-facts` show what would be sent, and send nothing. The decisions in the plan are made. All 428 Rust tests (2 were skipped, as usual) and 66 web tests passed. On the demo server with 425,000 events, the facts of an event took half a second, and those of `next` 10 seconds, of which the security check took 6. Not tried: the new queries on PostgreSQL, and the masking on requests from a real website.

Stage 2 of the AI Advisor is built (December 29, 2026): "Was this a real visitor?" can be asked in the panel, on every event and on "Blocked by mistake?". It works with OpenAI, Anthropic, Google Cloud, and DeepSeek, and is off until an admin chooses a company, stores a key, and agrees. DeepSeek was not in the plan and was added on request. Its terms promise less than those of the others, so the settings warn about it. The service checks every answer: a reason must name a fact that was sent, and a step only opens a form that a person has to confirm. The tests also found an older bug, now fixed: an event did not open when a rule matched at the very beginning of a long value.

All 462 Rust tests (3 were skipped: the usual 2, and the measurement with a real model) and 70 web tests passed. The settings and the advice on an event were looked at in a browser, wide, narrow, and dark, with made-up answers. **No real model was asked yet.** So nobody knows how good the answers are, every model is shown as "not tested", and the connections were only tried against a pretend server. Also not tried: PostgreSQL.

Stage 3 of the AI Advisor is built (December 29, 2026): it works on the command line and in the TUI too. `rakitra-waf advisor event ID` asks, waits, and shows the answer with the command for each step. Ctrl+C stops the question on the server. `status`, `set`, `test`, `helped`, and `off` do the rest. In the TUI, `i` on an event or in "Blocked by mistake?" opens the Advisor. That sends nothing: there, `i` asks and `s` shows what is sent. The settings are a new tab. In a small terminal, the TUI now shows what you agree to before the changed lines, because it was out of sight below them. "What should I do first?" cannot be asked yet, that is stage 4.

All 473 Rust tests (3 were skipped, as in stage 2) and 70 web tests passed. New tests run the real program, on the command line and in a terminal of 80x24, with a pretend server that answers the questions. Still no real model was asked, and PostgreSQL was not tried.

The random masking test found an old mistake, which is repaired: a request with quotes that do not belong together made masking fail, and the events that waited to be stored at that moment were lost. An attacker could have used this to stay out of the event log.

Stage 4 of the AI Advisor is built (December 29, 2026): "What should I do first?" can be asked on Home and on the security check, with `rakitra-waf advisor next`, and with `i` in the TUI. Rakitra WAF makes the list of tasks and decides what is urgent. The model only chooses, orders, and explains. When there is nothing to do, nothing is sent.

A real model was measured for the first time: `deepseek-flash` of DeepSeek, with made-up data only. For "What should I do first?" the order was right on all 20 made-up servers, two times. For "Was this a real visitor?" (106 cases) no attack was called a real visitor, 2 of 40 real visitors were called an attack, and no text of an attacker misled it. The [results](../docs/development/testing.md#ai-advisor) meet the targets that can be counted. A person then read the answers and accepted them, so this model is no longer shown as "not tested". On a Mac, no outside service could be reached, because the certificates of the system were not found. That is repaired.

All 485 Rust tests (4 were skipped: the usual 2, and the two measurements with a real model) and 72 web tests passed. The new screens were looked at in a browser, wide, narrow, and dark, with made-up answers. Not tried: PostgreSQL, and other models.

Stage 5 of the AI Advisor, the last one, is done (December 29, 2026). The decision: build "Can this rule start to block?" now, leave "What happened this week?" and questions in your own words for later, and add other providers when someone asks for them. There was too little feedback to choose by (2 answers).

"Can this rule start to block?" can be asked on "Ready to block?", with `rakitra-waf advisor ready RULE` or `--app NAME`, and with `i` in the TUI. The Advisor can only be more careful than the page: it cannot say yes when the page says that it is too early. `deepseek-flash` was right about all 28 made-up rules, asked once: it let no rule block that also found real visitors. A person still has to read its [reasons](../docs/development/testing.md#ai-advisor); at least one of the 92 was wrong. An old mistake was repaired too: people who may read answers but not ask saw every open task as "Done".

All 490 Rust tests (5 were skipped: the usual 2, and the 3 measurements with a real model) and 74 web tests passed. The new cards were looked at in a browser, wide, narrow, and dark, with made-up answers. Not tried: PostgreSQL with the new database version (10), and other models.

Stage 1 of the incidents and AI chat plan is built (December 29, 2026), on the branch `feature/incidents`. Suspicious requests of one visitor are put together as an incident, which shows how far an attack went: looking around, trying to sign in, attacking, planting a program, leaking data. This uses fixed rules and no AI, and never blocks anything by itself. It is in the panel, on the command line, and in the TUI. A report can be made as PDF, HTML, or Markdown. It says in plain English what happened and what to do now, and names Rakitra WAF as its maker.

An old mistake was repaired too: at every restart, two upgrades of the SQLite database ran again, and answers of the AI Advisor lost what they were about.

All 512 Rust tests (5 were skipped, as before) and 76 web tests passed. On a running server, made-up attacks were grouped correctly, and the pages and reports were looked at in a browser, wide, narrow, and dark. Not tried: PostgreSQL with the new database version (11). Not measured: the delay for each request. Grouping runs beside the requests, so none is expected, but stage 1 is only complete when this is measured.

Stage 2 of the same plan is built (December 29, 2026), on the branch `feature/ai-chat`: an AI chat that only looks. People ask in their own words, in the panel, with `rakitra-waf chat`, or in the TUI. The model looks things up with the rights of that person, which are checked again before every look and for every old message. What people type is masked before it is sent and before it is stored. It has no function to change anything. It is off by default, apart from the Advisor.

All 551 Rust tests (6 were skipped: the usual 2, and the 4 measurements with a real model) and 82 web tests passed. In the tests, pretend models tried to change things, made up facts and names, repeated text of an attacker, and never stopped looking. None of them got anything that the person may not see, and no known secret, IP, domain, or name was sent. That means that no hole was found, not that there is none. The pages were looked at in a browser, wide, narrow, and dark, with made-up answers; masking and the incident button were tried there on a real server.

The chat then got its own menu in the panel and a new page that fills the window: conversations by day on the left, every step of the model as it happens, facts that open in place, and the question box at the bottom. The server did not change for this, so the Rust tests were not run again. In the TUI it is still a tab under Activity.

**No real model was asked yet**, so nobody knows how good its answers are. 14 questions are ready for it: `cargo xtask advisor --question chat`. Stage 2 is only complete when one model passes. Also not tried: PostgreSQL with the new database version (12).

The panel speaks five languages, and people see their own time (December 29, 2026). The panel and its reports can be in English, Indonesian, Chinese, Russian, or Hindi, with a separate choice for reports, under Settings, "Language and time". The command line, the TUI, and the documentation stay in English. The server and its data stay in UTC, and the panel, the command line, the TUI, and reports show the time zone of the reader, who can also choose one (`--time-zone`, `RAKITRA_WAF_TIME_ZONE`, or the settings of the panel). The menu can be made narrow and shows the version, the conversations of the AI chat moved to the right and are closed at first, and reports only link to https://waf.rakitra.app.

All 558 Rust tests (6 were skipped, as before) and 96 web tests passed. Four tests of the TUI failed once while all other tests ran at the same time on the same computer, and passed when that part ran alone. In a headless browser on a running server, 31 pages were opened in the four new languages, wide and on a phone in dark mode, without errors or text that is too wide. Looking at the reports also showed mistakes that are repaired: a long Russian name covered the value next to it, and Hindi letters at the bottom of a page were not joined.

Three tests of the TUI failed now and then, also on GitHub, because they pressed a key before the page had its data (December 29, 2026). They now wait for the data. The TUI tests then passed 8 times in a row on a Mac. That was not enough: two others failed on GitHub. To find all of them, the TUI was made slow on purpose, by up to 1.2 seconds for each answer of the server. Three more waits were missing and are repaired, every key press now waits until the page is loaded, and all tests that use the TUI passed with three different delays. The servers of the tests also use ports that the system does not give to others.

The checks of GitHub can now run on your own computer first, with `sh .github/scripts/ci-local.sh` (December 29, 2026). It passed on a Mac, with a real Valkey server and the test server of Let's Encrypt. The packages were not tried there, because Docker did not start, and the eBPF test only runs on Linux. The library that puts letters together in PDF reports is no longer maintained, so `harfrust` took its place. All texts of reports in Russian, Hindi, and Chinese came out exactly the same.

The [README](../README.md) is new (December 29, 2026): the logo and badges at the top, what Rakitra WAF does in plain words, a quick start in five steps, measurements, and the avatars of all contributors. The avatars come from contrib.rocks, which reads them from GitHub, so new people appear by themselves once their work is on `main`. The commands of "Run from source" that start the server, block an attack, and list it were tried on a Mac with a debug build. The package installation was not tried again for this.

CI on GitHub now only runs for releases and hotfixes (December 29, 2026): on pull requests into `main`, on `main`, on version tags, and when someone starts it by hand. Work for `develop` is checked with `ci-local.sh`. That script cannot test eBPF, and only tries the packages with `--packages`, so problems there may first show at a release. The CI badge in the README has no status until something is merged into `main`.

**No native speaker has read the translations.** Answers of the AI Advisor and some technical messages of the server are still in English. `cargo deny` was not run, because it is not installed here; the licenses of all packages were compared with `deny.toml` by a script. The offline package now also has the licenses of the fonts, but was not built again.

The documentation is new (December 30, 2026), on the branch `feature/docs`. [`docs/`](../docs/README.md) now has a page for every subject: background, installation, configuration, the API, development, troubleshooting, and tutorials for the command line, the TUI, and the web panel. Every command, option, API operation, and setting is in it, which a script compared with the code. The links work, the YAML examples were loaded by the program, and the commands ran on a local server with made-up data. Only compared with the code: Let's Encrypt, Telegram, Discord, answers of AI providers, Kubernetes, several servers, remote access from another computer, feeds, and signed updates. The old documents are gone. This file and the business requirements moved to `xtask/`.

The bugs that were found while writing the documentation are repaired (December 30, 2026). The most important: the TUI crashed when its window was closed, and signing in did not work with `pnpm dev`. The others are columns that were not in line, unclear or partly Indonesian messages, and three commands that crashed when only a part of their output was read. There are new tests for the crash, for the output that is cut off, and for the message of a failed connection.

The repository got what people expect of an open source project (December 30, 2026): a fuller security policy, `SUPPORT.md`, `GOVERNANCE.md`, `CODEOWNERS`, settings for Dependabot, screenshots in the README, and a picture for links on social media. The screenshots show a real server with made-up data, and addresses that belong to nobody. Packages and the image now contain the licenses of all libraries and fonts, and a release only shows the notes of its own version. The licenses were collected on a Mac and the scripts were tried, but **the packages and the image were not built again**, because Docker did not start. The release workflow has still never run.

Work on the OpenSSF badges started (December 30, 2026). New: a weekly Scorecard and CodeQL, a [roadmap](../ROADMAP.md), `CITATION.cff`, and `.bestpractices.json` with prepared answers for the Best Practices badge. The images in the Dockerfile are pinned by digest. A test with the Scorecard program gave the public repository 4.6 out of 10 before this work. After it, the first real run gave 6.6. What is still low needs time or more people: the repository is new, and nobody else reviews changes yet. The first run of CodeQL had 30 alerts, and none of them was a real problem. The project has the [Best Practices badge](https://www.bestpractices.dev/projects/19031) at the level "passing". Three suggestions are not met: measuring how much the tests cover, CodeQL on every commit, and CI for `develop`.

People can now sponsor the project through [GitHub Sponsors](https://github.com/sponsors/ibnusurkati) (December 30, 2026), with a button on the repository and a part in the README.

The repository now has a [Code of Conduct](../CODE_OF_CONDUCT.md), and forms for bugs, normal requests that are blocked, and feature requests (December 30, 2026). The form for a new issue sends security problems to the private report.

Installing gets easier (December 30, 2026). `https://waf.rakitra.app` will have an install script and signed repositories for `apt`, `dnf`, and `apk`. There is a new package for Alpine, and the image and Helm chart go to `ghcr.io`. The panel can be opened on a domain with one command, `rakitra-waf panel open`, and gets its certificate from Let's Encrypt. The panel and the TUI can do it too, under Server, Remote access. GitHub Pages is on for this domain, and the DNS record exists, but the first release does not yet, so the install line only works after the first release. Until then, CI installs from a copy of the website on Debian, Ubuntu, Fedora, AlmaLinux, and Alpine.

The image is smaller (December 30, 2026): a download of 25 MB instead of 40 MB. It now has the static program. With the allocator of musl, the slowest 1% of 10 KB POST requests took 61 ms longer, so the static program uses `mimalloc`, which brings that to about 2 ms, as before. Memory in the same test stayed at about 51 MB. This was measured on a shared machine of GitHub with short runs, so only compare these numbers with each other.

CI builds the packages in two jobs at the same time, one for each C library (December 30, 2026). Before, one job did everything and took 30 to 40 minutes. The libraries and tools also stay in a cache, which GitHub deletes after 7 days without use. A release is still built from the start. The first run, with an empty cache, passed and took 31 minutes instead of 32 to 39. A later run that could use the cache took 41 minutes, with a few checks more, so the cache does not make the whole run faster. Building our own code for the static program takes most of the time.

The default branch on GitHub is `main` again (December 30, 2026). Pull requests go into `develop`, and `main` only gets code that is released. The check `gitflow` is now required for `main`, so other branches cannot be merged there. Until the first release, visitors see the first import there: an old README, no issue forms, and no settings for Dependabot. The weekly security checks do not run either.

Version 1.0 no longer waits for an outside security audit (December 30, 2026). It is now an idea for later in the [roadmap](../ROADMAP.md). The rule that every feature has to be done stays.

Every requirement in `features.toml` was checked against its proof (December 30, 2026). 104 of 109 are done now, and each names the tests or reports that prove it. The release check also looks whether a named test still exists. What was missing got built: tests for CAPTCHA, sign-in with OIDC and LDAP, the waiting room, dynamic pages, tokens that work once, gRPC, WebSocket, API schemas, threat feeds, signed patches, and turning the panel off. A new check opens every page of the panel in a real browser, on a phone and a computer, light and dark. It found one mistake: "Copy" buttons had no name for screen readers. That is repaired. CI now also runs the image with Compose and with Podman without root, and the package as a service of systemd. All of CI passed with this, on Intel and ARM. It showed that Podman without root loses visitors with IPv6 when the program only listens on `0.0.0.0`. The documentation now says to use `[::]` there.

The owner of the design approved the derived colors of the panel (December 30, 2026), so `UI-01` is done. The key for the `apt` and `dnf` repositories is made and stored on GitHub.

CI can now sign without a release (December 30, 2026). When it is started by hand, the job `signing` signs the files and a trial image like the release workflow does, with the same script, and checks the signatures. It also checks that a wrong signer and a changed list are refused. So 1.0.0 needs no release candidate.

From install to the first protected application (`G1`, December 30, 2026): the commands of the installation guide took 6 seconds on a clean Ubuntu 24.04 in a virtual machine with 2 processors and 2 GB. That includes copying the package, the service, an admin account with a code from an authenticator, adding an application, and a blocked attack. A script typed the commands, so the rest of the time is reading. The three pages of the guide have 2,440 words, which is about 12 minutes at 200 words per minute when someone reads all of it. Both together stay under 15 minutes. No person who is new to it has tried it yet, and the domain and HTTPS were not part of it.

The signatures of a release work (`SC-06`, December 30, 2026). [This run of CI](https://github.com/rakitra-apps/rakitra-waf/actions/runs/52675330026) signed the files and an image for both processors, and accepted them. It refused a wrong signer and a changed list. Every other job passed too, in 35 minutes. The release workflow uses the same script, but has not run itself yet.

Every requirement that 1.0 needs is done now: 107 of 109. The AI Advisor and chat (`EZ-13`, `EZ-15`) may stay open. CAPTCHA, OIDC, LDAP, Telegram, and Discord were tested with stand-in servers, not with the real services.

Version [1.0.0](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.0.0) is released (December 30, 2026). The install line was run on a clean Ubuntu 24.04 (ARM) from the real `https://waf.rakitra.app`: it installed 1.0.0 from the signed `apt` repository, and an attack was blocked. The other systems were only tried from a copy of the website in CI.

The first attempt of the release workflow failed, because GitHub denied the first push of the new image. The second attempt, without a change, passed. The workflow now tries such a push again, and can run again without cleaning the draft by hand.

The image and the Helm chart on `ghcr.io` are public (December 30, 2026), and can be read without signing in. They were not started from there yet.

There is a new page about [what an application knows about its visitors](../docs/configuration/visitor-information.md) (December 30, 2026). A test checks the headers that it promises. The examples for the frameworks have not been run yet.

Every fact now has one place, and other pages link to it (December 30, 2026): how fast we answer a security report in [SECURITY.md](../SECURITY.md), and what the money of sponsors is for in [SPONSORS.md](../SPONSORS.md). Two pages outside of the repository have to match it by hand. They are listed in [Releasing](../docs/development/releasing.md#make-a-release).

Version [1.0.1](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.0.1) is released (December 30, 2026). It has the new documentation and Rust 1.100.1, and the program works the same. The release workflow passed at the first attempt. The package lists on `https://waf.rakitra.app`, the image `latest`, and the Helm chart have 1.0.1, but it was not installed from there again. `cargo xtask release-check` now also finds files that still have an older version of the program or of Rust.

In CI for 1.0.1, the installation test on ARM failed once, because another process on the test machine of GitHub already used port 443. It passed when it ran again. The log does not say which process it was. The test now shows it when it fails.

The next release needs one decision only: merging its pull request into `main` (December 30, 2026). Workflows then make the tag, check that every file is there, publish the release, and open the pull request back into `develop`. The two scripts were tried on a computer with a stand-in for GitHub. The workflows themselves can only run at the next release.

Dependabot no longer makes commits or pull requests (December 31, 2026). It only reports known vulnerabilities, and a person updates the libraries. Its one commit now has the maintainer as author, so the history from that commit on was written again: `main`, `develop`, and the tags `v1.0.1`, `v1.0.2`, and `v1.1.0` have new commit IDs with the same files. The releases were not built again, so their signatures name the old IDs. Whoever has a copy of the repository has to clone it again.

CI only builds and tries the packages for a new version (December 31, 2026). Before, every pull request into `main` and every merge took over 30 minutes, and the workflow `release` built everything once more. The other checks take about 5 minutes. The new check `packages-ready` is required for `main` instead of the jobs that can be skipped.

There is a new page about [private and public access](../docs/installation/private-or-public.md), a [list of releases](../docs/releases.md) that `cargo xtask releases` writes from `CHANGELOG.md`, and every page about installing shows how to update and how to install a certain version (December 31, 2026). The steps were run in a virtual machine (ARM) with a real WireGuard connection, a stand-in for the CDN, and a self-made certificate: the panel and a private application answered only the VPN. Going to another version and back was run on Ubuntu, Fedora, Alpine, with the offline package on Ubuntu, Docker Compose, and Helm on `k3s`. Not run: updating from the package repositories to a newer version, going back with data that an older version cannot read, and the steps for the source code. They are released with version 1.2.1, in which the program works the same as in 1.2.0.

On December 31, 2026, after the release of 1.2.0, the image on `ghcr.io` could not be downloaded without signing in for a while. The reason is not known. From 1.2.1 on, the workflows check this for the image and the Helm chart. A version is not published while its image is not public.

Building the packages should take less time from the next release on (December 31, 2026). The workflow `release` builds the two programs at the same time, CI no longer builds the static program twice on Intel, and `cargo-about` and `cargo-cyclonedx` are downloaded and checked instead of built. The cache of the libraries does not depend on our version anymore, and `main` keeps it, so it helps from the second release on. In a virtual machine (ARM), the libraries took 459 seconds the first time and 2 seconds with another version, and the licenses and the SBOM were the same as those of 1.2.1. The workflows ran for the first time for 1.3.0: `release` took 32 minutes, and 43 minutes for 1.2.1.

Version [1.3.0](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.3.0) is released (January 1, 2027), with DNS and the new ways to the panel. All workflows passed at the first attempt. The image, `latest`, and the Helm chart can be downloaded without signing in, and the website lists the version. It was not installed from there again. CodeQL reported one made-up value in the test of a signature, which was closed as "used in tests".

## Next

1. Ask someone new to install it, and repair what they stumble over.
2. Require the other CI checks for `main` on GitHub too, not only `gitflow` ([how](../CONTRIBUTING.md#repository-settings-for-maintainers)).
3. Try notifications to a real Telegram and Discord, and a real Prometheus and SIEM.

## Where we are

"Done" means the stage's requirement has been shown by tests on a developer machine.

| Stage | Contents | State |
|---|---|---|
| 1 | Forwarding visitors to a website safely (HTTPS) | Done |
| 2 | Recognizing attacks | Done |
| 3 | Keeping ordinary visitors from being blocked | Done |
| 4 | Management screens and server installation | Done, measured in a virtual machine of the size of the reference server |
| 5 | Holding back bots and repeated login attempts | Done |
| 6 | More kinds of applications and rules | Done |
| 7 | Running on many servers at once | Done, tried on a `k3s` cluster of virtual machines |
| 8 | Proof for every requirement, then the official release | Done: 1.0.0 is released, with 107 of 109 requirements proven |

Last test run: 381 passed, 0 failed with Valkey for the scale test, plus the eBPF test on Ubuntu 24.04 (also through the installed service), and 33 web tests (Linux, December 28, 2026). The ACME test, which needs Pebble, was not run. Tests cannot guarantee that there are no bugs.

## Measurements

| What | Result | Target |
|---|---|---|
| Attacks caught (BlazeHTTP) | 92.25% | at least 70% |
| Ordinary visitors wrongly blocked | 0.042% | below 0.1% |
| GoTestWAF | 82.59% blocked, every ordinary request passed | for comparison |
| OWASP CRS v4.28.0 rule tests | 4766 passed, 54 failed | recorded |
| Load of 1,000 requests per second (Mac) | all served, 42 MB of memory | memory below 256 MB |
| Added p99 delay at 1,000 requests per second (reference size, see below) | GET 0.34 ms, HTTPS GET 2.47 ms, 10 KB JSON POST 1.80 ms; worst round 4.76 ms (HTTPS) | below 5 ms |
| Memory in that test | 55 MB at most | below 256 MB |
| Inspecting a small GET request (Apple M1, December 30, 2026) | 9.1 µs on average, p99 12.7 µs | below 0.5 ms |
| Install the `.deb` to the first blocked attack, by script | 3 seconds | a person: under 15 minutes, not measured |
| Kubernetes test inside the cluster (`tests/k8s/e2e.sh`) | 24 of 24, on `k3s` 1.37.4 (3 nodes) and on `kind` | all pass |
| Kubernetes test from outside (`tests/k8s/external.sh`) | see below | pods and a node can go away |
| Random input tests (15 minutes per target) | no crashes | longer in stage 8 |

Most failing CRS tests come from stricter XML body inspection, from our own SQL detector (not libinjection), and from tests that depend on the settings of the CRS test tool.

Attacks that still get through most often: email injection, some NoSQL and shell commands, Windows UNC paths, and XXE in UTF-7.

### Repeating the measurements

```bash
cargo run --release -p xtask -- dataset <BlazeHTTP testcases folder> --list
cargo run --release -p xtask -- bench
tests/measure.sh <BlazeHTTP testcases folder> <GoTestWAF folder>
tests/load.sh <image of rakitra-waf>         # delay and memory at 1,000 requests per second, in containers
WAF_HOST=<ip> APP_HOST=<ip> tests/load.sh    # against an installed server, from another machine
tests/k8s/e2e.sh <image repository> <tag>    # on a test cluster, see the top of the file
tests/k8s/external.sh <image repository> <tag>  # from outside the cluster, through its load balancer
cargo xtask crs-regression <CRS folder>      # the report goes to target/
cargo +nightly fuzz run body                 # also: decode, config, crs
```

- BlazeHTTP: commit `afc88a94d03db1cd52156c34c3c9c58053c9f658`. GoTestWAF: v0.5.11. The test sets are not kept in this repository because their licenses differ.
- What is measured is `examples/rakitra-waf.yaml` in `block` mode, through the proxy.
- Rules are tuned with only half of the samples (folders `00` to `7f`). The other half is for measuring.
- No rule may name a host, path, or value from a single sample.
- Reference server: 2 vCPU x86-64, 4 GB RAM, Ubuntu 24.04. Speed targets only count when measured there.
- The delay above was measured in a KVM virtual machine with 2 vCPUs, 4 GB, and Ubuntu 24.04, with the installed `.deb` and its service. The host has an Intel Core Ultra 5 245K, and the machine was pinned to two of its efficiency cores. The application and the load ran in a second virtual machine, over a virtual network. Three rounds of 60 seconds for each kind of request, median shown. A physical or rented server has not been measured.

### Kubernetes from outside

Cluster: `k3s` 1.37.4 in virtual machines, one control plane and three workers, MetalLB 0.16.2 in layer 2 mode, two replicas. Ten requests per second.

| What happens | `externalTrafficPolicy: Local` (default), 2 runs | `Cluster`, 3 runs |
|---|---|---|
| One pod is deleted | 0 failed | 0 failed |
| Rolling restart | 9 and 10 failed | 0 failed |
| A node is drained | 10 and 10 failed | 0 failed |
| A node loses power | back after at most 9 s, at most 5 failed | back after 44 and 47 s, about half failed until then; once 98 s |

- With `Local`, the address moves to another node only when the old pod stops, which interrupts requests for about a second. Deleting the pod on the announcing node showed it each of three times, another pod never.
- With `Cluster`, Kubernetes keeps sending requests to the lost pod until it marks the node as failed. The 98 seconds did not repeat and were not explained.
- In one `kind` run, every HTTPS request of the test failed while HTTP worked. It did not happen again, and the cause is not known.
- Not tried: a cloud load balancer, cloud storage, and a lost node that holds a persistent volume.

## Not built yet, or limited

- CRS response rules are not run. Compressed WebSocket messages are not supported.
- ClickHouse is not built. PostgreSQL is not part of the built-in backup.
- Redis without TLS. Only rate limits are shared between servers; login locks, tokens, and the queue are not.
- Learned API schemas (before approval) are lost when the service restarts.
- On Kubernetes older than 1.30, a rolling restart loses some requests.
- eBPF needs two more capabilities than the installed service has, see [ebpf/README.md](../ebpf/README.md).
- The "how many IPs would be affected" simulation for rate limits does not exist yet.
- LDAP cannot search for accounts or restrict groups yet.
- The release key exists, but nothing was signed with it yet. The SBOM and `cosign` signing are written but have not been run.
- The owner of the design still needs to approve the `card`, `border`, and `muted-foreground` colors.

More limits are listed in the [architecture](../docs/development/architecture.md#known-limits).

## Install packages

Built for Intel/AMD and ARM servers. Both have been installed, run, and removed on Debian, Ubuntu, and Fedora on a developer machine. Both were rebuilt on December 28, 2026. The `.deb` was installed on Ubuntu 24.04; the `.rpm` has not been installed since the rebuild.

## Decisions made

- **TLS uses OpenSSL** compiled into the program. Its API is stable, its license fits AGPL-3.0, and the result does not depend on the server's OpenSSL. The consequence is that OpenSSL security fixes must ship through Rakitra WAF releases. Building needs Perl, a C compiler, and `cmake`.
- **GeoIP:** users install their own `.mmdb` files.
- **Versions:** stages 1 to 7 use `0.1.0-alpha` to `0.7.0-alpha`, stage 8 uses `1.0.0-rc`. `1.0.0` is released only when `cargo xtask release-check --as-version 1.0.0` passes.
