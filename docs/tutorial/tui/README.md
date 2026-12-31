# TUI tutorial

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md)

The TUI is a full-screen interface inside your terminal. You use it with the keyboard. It is handy over SSH, when you want to look around without remembering commands. Start it on the server:

```sh
sudo rakitra-waf tui
```

Read [Getting started](getting-started.md) first, and keep [Keys and commands](keys-and-commands.md) at hand.

| I want to | Read | Where in the TUI |
|---|---|---|
| Start, sign in to another server, and find my way | [Getting started](getting-started.md) | `1` Home |
| Look up a key or a command | [Keys and commands](keys-and-commands.md) | `?` and `:` |
| Add an application, or change its settings | [Applications](applications.md) | `2` Applications |
| Limit requests, protect a login, or add a sign-in page | [Bots, limits, and gate](bots-limits-and-gate.md) | `2` Applications, then a tab |
| Find out why a request was blocked | [Events](events.md) | `3` Activity, Events |
| See a whole attack | [Incidents](incidents.md) | `3` Activity, Incidents |
| Let a normal request through | [False positives and exceptions](false-positives-and-exceptions.md) | `3` Activity, Blocked by mistake? and Exceptions |
| See numbers and trends | [Statistics](statistics.md) | `3` Activity, Statistics |
| Ask a language model | [AI Advisor and AI chat](ai-advisor-and-chat.md) | `i`, and `3` Activity, AI chat |
| Add or test a rule | [Rules](rules.md) | `4` Protection, Rules |
| Refuse or allow an IP or country | [IPs and countries](ips-and-countries.md) | `4` Protection, IPs and countries |
| Learn and enforce the shape of an API | [API protection](api-protection.md) | `4` Protection, API protection |
| Know what is safe to block, and try a change | [Replay and readiness](replay-and-readiness.md) | `4` Protection, Ready to block? and Try a change |
| Install rules from others | [Rule packages and feeds](rule-packages-and-feeds.md) | `4` Protection, Rule packages |
| Find weak spots, and see all servers | [Security check and cluster](security-check-and-cluster.md) | `5` Server, Security check and Servers |
| Make and restore a backup | [Backup and restore](backup-and-restore.md) | `5` Server, Backup |
| Let other computers connect | [Getting started](getting-started.md#allow-other-computers) | `5` Server, Remote access |
| Install a new version | [Updates](updates.md) | `5` Server, Updates |
| Manage people and programs, and see who did what | [Users, tokens, and audit](users-tokens-and-audit.md) | `7` Settings, Users, API tokens, and Audit log |
| Get alerts, and connect Prometheus or a log server | [Notifications, metrics, and syslog](notifications-metrics-and-syslog.md) | `7` Settings, Notifications, and `5` Server, Monitoring |
| Let domains lead here, and manage DNS records | [DNS](dns.md) | `6` DNS |
| Choose what is kept and hidden | [Data and privacy](data-and-privacy.md) | `7` Settings, Data and privacy |
| Go back to an old version of the settings | [Configuration and history](configuration-and-history.md) | `7` Settings, Configuration |

---

Previous: [Rule packages and feeds in the CLI](../cli/rule-packages-and-feeds.md) · Next: [Getting started with the TUI](getting-started.md)
