# CLI tutorial

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md)

The command line does everything that Rakitra WAF can do. It fits quick checks, scripts, and work over SSH. Every command starts with `rakitra-waf`.

Read [Getting started](getting-started.md) first. It explains how to connect, how a change is confirmed, and the options that every command shares.

| I want to | Read |
|---|---|
| Connect, sign in to another server, and learn the shared options | [Getting started](getting-started.md) |
| Add an application, change it, or switch it to block | [Applications](applications.md) |
| Add a virtual patch, test a rule, or change its mode | [Rules](rules.md) |
| Refuse or allow an IP, country, or network | [IPs and countries](ips-and-countries.md) |
| Limit requests, protect a login, or put a password in front | [Bots, limits, and gate](bots-limits-and-gate.md) |
| Learn and enforce the shape of an API | [API protection](api-protection.md) |
| Find out why a request was blocked | [Events](events.md) |
| See a whole attack, and send a report | [Incidents](incidents.md) |
| Let a normal request through | [False positives and exceptions](false-positives-and-exceptions.md) |
| See numbers and trends | [Statistics](statistics.md) |
| Try a change on recorded requests | [Replay and readiness](replay-and-readiness.md) |
| Ask a language model for advice | [AI Advisor and AI chat](ai-advisor-and-chat.md) |
| Manage people and programs, and see who changed what | [Users, tokens, and audit](users-tokens-and-audit.md) |
| Get alerts, and connect Prometheus or a SIEM | [Notifications, metrics, and syslog](notifications-metrics-and-syslog.md) |
| Let domains lead here, and manage DNS records | [DNS](dns.md) |
| Choose how long data is kept | [Data and privacy](data-and-privacy.md) |
| Make and restore a backup | [Backup and restore](backup-and-restore.md) |
| Install a new version | [Updates](updates.md) |
| Edit the file, and go back to an old version | [Configuration and history](configuration-and-history.md) |
| Find weak spots, or run several servers | [Security check and cluster](security-check-and-cluster.md) |
| Use OWASP CRS or a threat feed | [Rule packages and feeds](rule-packages-and-feeds.md) |

## All commands

| Command | What it does |
|---|---|
| [`run`](getting-started.md#run) | Start the proxy and the panel |
| [`init`](getting-started.md#init) | Create the first admin |
| [`status`](getting-started.md#status) | Is the service running? |
| [`login`](getting-started.md#login), [`logout`](getting-started.md#logout) | Use another server |
| [`panel`](getting-started.md#panel-open) | Open the web panel on a domain |
| [`tui`](getting-started.md#tui) | Open the terminal interface |
| [`completions`](getting-started.md#completions) | Complete commands with Tab |
| [`app`](applications.md) | Applications |
| [`rule`](rules.md) | Rules and virtual patches |
| [`access`](ips-and-countries.md) | IPs, countries, and networks |
| [`schema`](api-protection.md) | API schemas |
| [`events`](events.md) | Blocked and flagged requests |
| [`incident`](incidents.md) | Attack chains and reports |
| [`false-positive`](false-positives-and-exceptions.md#false-positive-list), [`exception`](false-positives-and-exceptions.md#exception-list) | Requests blocked by mistake |
| [`stats`](statistics.md) | Numbers over time |
| [`replay`](replay-and-readiness.md#replay), [`readiness`](replay-and-readiness.md#readiness) | Try changes, and see which rules can block |
| [`advisor`](ai-advisor-and-chat.md), [`chat`](ai-advisor-and-chat.md#chat-ask) | Ask a language model |
| [`user`](users-tokens-and-audit.md), [`token`](users-tokens-and-audit.md#token-list), [`audit`](users-tokens-and-audit.md#audit) | People, programs, and who did what |
| [`notification`](notifications-metrics-and-syslog.md), [`metrics`](notifications-metrics-and-syslog.md#metrics-status), [`syslog`](notifications-metrics-and-syslog.md#syslog-status) | Connections to other systems |
| [`dns`](dns.md) | Records at a DNS provider |
| [`data`](data-and-privacy.md) | Retention, recording, and masking |
| [`backup`](backup-and-restore.md), [`restore`](backup-and-restore.md#restore) | Backups |
| [`update`](updates.md) | New versions |
| [`config`](configuration-and-history.md), [`reload`](configuration-and-history.md#reload) | The configuration file and its history |
| [`doctor`](security-check-and-cluster.md#doctor), [`cluster`](security-check-and-cluster.md#cluster-status) | Security check, and several servers |
| [`rule-set`](rule-packages-and-feeds.md), [`feed`](rule-packages-and-feeds.md#feed-list) | Rules from others |

---

Previous: [Tutorials](../README.md) · Next: [Getting started with the CLI](getting-started.md)
