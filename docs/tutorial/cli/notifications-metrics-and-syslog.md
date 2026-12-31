# Notifications, metrics, and syslog in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

Get a message when something happens, send numbers to Prometheus, and send events to a SIEM. The same topic for the [TUI](../tui/notifications-metrics-and-syslog.md) and the [web panel](../web/notifications-metrics-and-syslog.md). All settings are in [Integrations](../../configuration/integrations.md).

## Get a message on Telegram

1. In Telegram, talk to `@BotFather`, make a bot, and copy its token.
2. Add the bot to a group, or send it a message. For a group, find its chat ID, a number that starts with `-100`.
3. Write the token to a file, so that it does not stay in the history of your shell.
4. Turn it on and send a test:

   ```sh
   rakitra-waf notification telegram --chat=-1001234567890 --token-file token.txt
   rakitra-waf notification test telegram
   ```

5. Delete `token.txt`. The server has its own copy.

## notification status

Shows the three channels, when you get a message, and the last error.

```
rakitra-waf notification status [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf notification status
Telegram  ○ not set up
Discord   ○ not set up
Webhook   ● http://127.0.0.1:3000  ✓ last sent 2026-12-30 00:40 +07:00

● Block spike
● Upstream down
● Certificate
● Every block
Pause: 30 minutes
```

`●` is on and `○` is off.

## notification list

Shows the latest notifications since the service started, also those that could not be sent.

```
rakitra-waf notification list [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf notification list
No notifications since the service started.
```

## notification telegram

```
rakitra-waf notification telegram [OPTIONS] --chat <CHAT>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--chat <CHAT>` | required | Chat ID, or @channel_name. |
| `--token-file <TOKEN_FILE>` | not set | File containing the bot token, or - to read it from stdin. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf notification telegram --chat=-100123 --token-file token.txt --dry-run
--- active
+++ new
@@ -110,5 +110,8 @@
 notifications:
   every_block: true
   pause_minutes: 30
+  telegram:
+    chat_id: "-100123"
+    token_file: /var/lib/rakitra-waf/secrets/telegram-398fc69754cb6c1d
 exception 2: shop POST /admin/articles/* rules xss-001 in body:content, until 2027-01-28 17:40 UTC
 exception 1: shop GET /checkout rules traversal-001 in query:note, until 2027-01-28 17:40 UTC
```

Write `--chat=` with the equals sign, because the number starts with a minus. To change only the chat, leave out `--token-file`. A public channel works with its name, `--chat=@shop_alerts`.

## notification discord

In Discord, open the settings of the channel, choose Integrations, then Webhooks, and copy the address of a new webhook into a file.

```
rakitra-waf notification discord [OPTIONS] --url-file <URL_FILE>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--url-file <URL_FILE>` | required | File containing the Discord webhook address, or - to read it from stdin. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```sh
rakitra-waf notification discord --url-file discord.txt
rakitra-waf notification test discord
```

## notification webhook

Sends JSON to an address of your own. Slack, Mattermost, and similar services can read it too. [Integrations](../../configuration/integrations.md#notifications) shows the JSON.

```
rakitra-waf notification webhook [OPTIONS] --url-file <URL_FILE>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--url-file <URL_FILE>` | required | File containing the address, or - to read it from stdin. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf notification webhook --url-file url.txt --yes
Applied as version 22.
```

With an address that starts with `http://`, you get a warning that messages are not encrypted.

## notification when

Chooses when you get a message. What you leave out stays as it is.

```
rakitra-waf notification when [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--spikes <true\|false>` | not set | Spike in blocked requests. One of `true`, `false` |
| `--upstreams <true\|false>` | not set | Upstream going down and recovering. One of `true`, `false` |
| `--certificates <true\|false>` | not set | Certificate about to expire or that could not be issued. One of `true`, `false` |
| `--every-block <true\|false>` | not set | Every blocked request, grouped during the pause. One of `true`, `false` |
| `--pause <MINUTES>` | not set | Pause between notifications about the same thing, in minutes. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf notification when --every-block true --pause 30 --yes
Applied as version 23.
```

`--every-block true` is for a server with few attacks. The messages contain addresses of visitors.

## notification test

```
rakitra-waf notification test [OPTIONS] <CHANNEL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<CHANNEL>` | required | The channel to test. One of `telegram`, `discord`, `webhook` |

```console
$ rakitra-waf notification test webhook
✓ Test message sent to webhook.
```

If it fails, the answer says why, such as a wrong token or an address that does not exist.

## notification off

Removes one channel. The others stay.

```
rakitra-waf notification off [OPTIONS] <CHANNEL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<CHANNEL>` | required | The channel to remove. One of `telegram`, `discord`, `webhook` |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf notification off webhook --yes
Applied as version 24.
```

## metrics status

```
rakitra-waf metrics status [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf metrics status
Address  http://127.0.0.1:9100/metrics
Token    none
Status   ✓ ready

# HELP rakitra_waf_requests_total Requests, by what happened to them
# TYPE rakitra_waf_requests_total counter
rakitra_waf_requests_total{app="blog",result="passed"} 0
rakitra_waf_requests_total{app="blog",result="flagged"} 1
rakitra_waf_requests_total{app="blog",result="blocked"} 0
rakitra_waf_requests_total{app="shop",result="passed"} 47
rakitra_waf_requests_total{app="shop",result="flagged"} 11
rakitra_waf_requests_total{app="shop",result="blocked"} 7
# HELP rakitra_waf_error_responses_total Error responses, without blocked requests
# TYPE rakitra_waf_error_responses_total counter
rakitra_waf_error_responses_total{app="blog",class="4xx"} 0
rakitra_waf_error_responses_total{app="blog",class="5xx"} 0
rakitra_waf_error_responses_total{app="shop",class="4xx"} 0
rakitra_waf_error_responses_total{app="shop",class="5xx"} 0
# HELP rakitra_waf_rule_matches_total Matches of each rule
# TYPE rakitra_waf_rule_matches_total counter
rakitra_waf_rule_matches_total{app="blog",rule="blog-secret-files"} 1
rakitra_waf_rule_matches_total{app="blog",rule="blog-wp-config"} 1
rakitra_waf_rule_matches_total{app="blog",rule="traversal-001"} 1
rakitra_waf_rule_matches_total{app="shop",rule="rce-001"} 2
rakitra_waf_rule_matches_total{app="shop",rule="shop-secret-files"} 3
rakitra_waf_rule_matches_total{app="shop",rule="sqli-001"} 3
rakitra_waf_rule_matches_total{app="shop",rule="traversal-001"} 11
rakitra_waf_rule_matches_total{app="shop",rule="upload-001"} 1
rakitra_waf_rule_matches_total{app="shop",rule="webshell-001"} 1
rakitra_waf_rule_matches_total{app="shop",rule="xss-001"} 3
# HELP rakitra_waf_inspection_duration_seconds Time that inspecting a request added
# TYPE rakitra_waf_inspection_duration_seconds histogram
rakitra_waf_inspection_duration_seconds_bucket{app="blog",le="0.000064"} 0
rakitra_waf_inspection_duration_seconds_bucket{app="blog",le="0.000128"} 0
# HELP rakitra_waf_requests_total Requests, by what happened to them
# HELP rakitra_waf_error_responses_total Error responses, without blocked requests
# HELP rakitra_waf_rule_matches_total Matches of each rule
# HELP rakitra_waf_inspection_duration_seconds Time that inspecting a request added
# HELP rakitra_waf_request_duration_seconds Time from a request to the end of its answer
# HELP rakitra_waf_upstream_healthy Whether an upstream answers
# HELP rakitra_waf_upstream_active_requests Requests in progress at an upstream
# HELP rakitra_waf_certificate_expiry_days Days until the certificate ends
# HELP rakitra_waf_build_info Version of the program
# HELP rakitra_waf_storage_available Whether the database can be used
# HELP rakitra_waf_events_dropped_total Events and recordings that were not stored
# HELP rakitra_waf_notifications_dropped_total Notifications that did not fit in the queue
# HELP process_start_time_seconds When the process started
```

While it is off:

```console
$ rakitra-waf metrics status
The metrics endpoint is off.
```

## metrics set

Opens the address for Prometheus. The numbers are at `/metrics`.

```
rakitra-waf metrics set [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--listen <LISTEN>` | not set | IP and port. If empty, keeps the current one, or 127.0.0.1:9100. |
| `--token <TOKEN>` | `keep` | What to do with the token that Prometheus must send. One of `keep` (leave it as it is), `new` (create a new token and show it once), `none` (no token) |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf metrics set --listen 127.0.0.1:9100 --yes
Applied as version 20.
```

If Prometheus runs on another computer, choose an address that it can reach, and add a token. The connection has no TLS, so this counts as weaker protection:

```sh
rakitra-waf metrics set --listen 10.0.0.5:9100 --token new
```

The token is shown once. Give it to Prometheus as [described here](../../configuration/integrations.md#metrics).

## metrics show

Prints the numbers as Prometheus reads them. It works while the address is closed too.

```
rakitra-waf metrics show [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf metrics show
# HELP rakitra_waf_requests_total Requests, by what happened to them
# TYPE rakitra_waf_requests_total counter
rakitra_waf_requests_total{app="shop",result="passed"} 47
rakitra_waf_requests_total{app="shop",result="flagged"} 11
rakitra_waf_requests_total{app="shop",result="blocked"} 7
...
```

| Name | Meaning |
|---|---|
| `rakitra_waf_requests_total` | Requests, by application and result |
| `rakitra_waf_error_responses_total` | Error answers of your application |
| `rakitra_waf_rule_matches_total` | Matches of each rule |
| `rakitra_waf_inspection_duration_seconds` | Time that the inspection of a request added |
| `rakitra_waf_request_duration_seconds` | Time from a request to the end of its answer |
| `rakitra_waf_upstream_healthy` | `1` when an upstream answers |
| `rakitra_waf_upstream_active_requests` | Requests in progress |
| `rakitra_waf_certificate_expiry_days` | Days until a certificate ends |
| `rakitra_waf_build_info` | Version of the program |
| `rakitra_waf_storage_available` | `1` when the database can be used |
| `rakitra_waf_events_dropped_total` | Events that could not be stored |
| `rakitra_waf_notifications_dropped_total` | Notifications that did not fit in the queue |
| `process_start_time_seconds` | When the program started |

## metrics off

```
rakitra-waf metrics off [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf metrics off --yes
Applied as version 21.
```

## syslog status

```
rakitra-waf syslog status [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf syslog status
Target   127.0.0.1:1514
Status   ✕ sending failed: Connection refused (os error 61)
Sent     1
Queued   0
Dropped  0
```

"Queued" are messages that wait because the server is down. "Dropped" did not fit in the queue. Here nothing listens at the address, so the status says that the connection was refused.

## syslog set

Sends each event and each entry of the audit log to a log server or SIEM.

```
rakitra-waf syslog set [OPTIONS] <ADDRESS>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<ADDRESS>` | required | host:port, e.g. siem.example.com:6514. |
| `--protocol <PROTOCOL>` | `tls` | How to send. Only `tls` is encrypted. One of `tls`, `tcp`, `udp` |
| `--format <FORMAT>` | `json` | How each message is written. One of `json`, `cef` |
| `--ca <CA>` | not set | PEM file on this server with the CA that signed the SIEM certificate. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```sh
# Encrypted, the normal choice
rakitra-waf syslog set siem.example.com:6514

# With the certificate authority of your own company
rakitra-waf syslog set siem.example.com:6514 --ca /etc/rakitra-waf/siem-ca.pem

# Without encryption, for a log server on the same machine
rakitra-waf syslog set 127.0.0.1:1514 --protocol udp --format cef
```

```console
$ rakitra-waf syslog set 127.0.0.1:1514 --protocol udp --format cef --yes
Applied as version 25.
```

## syslog test

```
rakitra-waf syslog test [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf syslog test
✓ Test message sent. UDP does not report whether it arrived, so check the SIEM.
```

With `tls` and `tcp`, a connection that fails is reported.

## syslog off

```
rakitra-waf syslog off [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf syslog off --yes
Applied as version 26.
```

---

Previous: [Users, tokens, and audit in the CLI](users-tokens-and-audit.md) · Next: [DNS in the CLI](dns.md)
