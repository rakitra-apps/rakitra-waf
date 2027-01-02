# Web panel tutorial

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md)

The panel shows everything in your browser, with explanations next to each setting. It is the easiest way to start, and people need only a browser to use it.

Read [Getting started](getting-started.md) first. It explains how to open the panel, make an account, and confirm a change.

| I want to | Read | Where in the panel |
|---|---|---|
| Open the panel and sign in | [Getting started](getting-started.md) | Home |
| Add an application, or change its settings | [Applications](applications.md) | Applications |
| Limit requests, protect a login, or add a sign-in page | [Bots, limits, and gate](bots-limits-and-gate.md) | Applications, then a section |
| Find out why a request was blocked | [Events](events.md) | Activity, Events |
| See a whole attack, and send a report | [Incidents](incidents.md) | Activity, Incidents |
| Let a normal request through | [False positives and exceptions](false-positives-and-exceptions.md) | Activity, Blocked by mistake? |
| See numbers and trends | [Statistics](statistics.md) | Activity, Statistics |
| Watch each request, hear an alarm, and share it | [Live traffic](live-traffic.md) | Live traffic, when it is turned on |
| Ask a language model | [AI Advisor and AI chat](ai-advisor-and-chat.md) | AI chat, and Settings, AI Advisor |
| Add or test a rule | [Rules](rules.md) | Protection, Rules |
| Refuse or allow an IP or country | [IPs and countries](ips-and-countries.md) | Protection, IPs and countries |
| Learn and enforce the shape of an API | [API protection](api-protection.md) | Protection, API protection |
| Know what is safe to block, and try a change | [Replay and readiness](replay-and-readiness.md) | Protection, Ready to block? |
| Use rules from others | [Rule packages and feeds](rule-packages-and-feeds.md) | Protection, Rule packages |
| Find weak spots, and see all servers | [Security check and cluster](security-check-and-cluster.md) | Server, Security check |
| Make and restore a backup | [Backup and restore](backup-and-restore.md) | Server, Backup |
| Open the panel for other computers | [Getting started](getting-started.md#open-the-panel-for-other-computers) | Server, Remote access |
| Install a new version | [Updates](updates.md) | Server, Updates |
| Manage people and programs, and see who did what | [Users, tokens, and audit](users-tokens-and-audit.md) | Settings, Users |
| Get alerts, and connect Prometheus or a log server | [Notifications, metrics, and syslog](notifications-metrics-and-syslog.md) | Settings, Notifications, and Server, Monitoring |
| Let domains lead here, and manage DNS records | [DNS](dns.md) | DNS Provider |
| Choose what is kept and hidden | [Data and privacy](data-and-privacy.md) | Settings, Data and privacy |
| Go back to an old version of the settings | [Configuration and history](configuration-and-history.md) | Settings, Configuration |

## Who sees what

| Role | Pages |
|---|---|
| Viewer | Home, Applications, Activity, Rules, and Ready to block?. Cannot change anything |
| Operator | Also IPs and countries, API protection, Try a change, Rule packages, Security check, Servers, and Configuration to read. Decides about blocked visitors, makes exceptions, blocks IPs, and turns protection on or off |
| Admin | Everything |

An account that is only for some applications does not see pages about the whole server.

---

Previous: [Rule packages and feeds in the TUI](../tui/rule-packages-and-feeds.md) · Next: [Getting started with the web panel](getting-started.md)
