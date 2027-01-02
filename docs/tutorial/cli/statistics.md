# Statistics in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

See how many requests come in, how many are attacks, and how much time the inspection takes. The same topic for the [TUI](../tui/statistics.md) and the [web panel](../web/statistics.md).

## stats

```
rakitra-waf stats [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--app <APP>` | not set | Only this application. |
| `--since <SINCE>` | `24h` | Time range up to now, e.g. 1h, 24h, or 30d. |
| `--live` | off | Show numbers every second until stopped. |

```console
$ rakitra-waf stats --since 24h
2026-12-29 00:30 +07:00 to 2026-12-30 00:40 +07:00
Request               66
Blocked                7
Flagged               12
Error 4xx              0
Error 5xx              0
Inspection    p50 0.144 ms  p95 1.2 ms  p99 18 ms
Response      p50 0.704 ms  p95 1.7 ms  p99 18 ms

Request       ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█
Blocked       ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█

Attack categories
        12  path_traversal
         4  custom
         3  sql_injection
         3  xss
         2  command_injection
         1  upload
         1  webshell

Top IPs
         8  203.0.113.9
         7  127.0.0.1
         1  192.0.2.21
         1  192.0.2.22
         1  192.0.2.23
         1  192.0.2.24

Most attacked paths
         5  shop  /search
         4  shop  /checkout
         2  shop  /.env
         2  shop  /download
         2  shop  /ping
         1  blog  /wp-config.php.bak
         1  shop  /.git/config
         1  shop  /rakitra-waf-test-8965ca2d
         1  shop  /upload

Rule performance
        12  traversal-001  3 blocked, 1 false positive groups
         3  shop-secret-files  2 blocked
         3  sqli-001  2 blocked
         3  xss-001  1 blocked
         2  rce-001  1 blocked
         1  blog-secret-files  0 blocked
         1  blog-wp-config  0 blocked
         1  upload-001  1 blocked
         1  webshell-001  1 blocked
```

How to read it:

| Part | Meaning |
|---|---|
| Request | All requests |
| Blocked, Flagged | Refused, and recorded but passed on |
| Error 4xx, 5xx | Error answers of your application. Blocked requests are not counted |
| Inspection | Time that Rakitra WAF needed. `p95 1.2 ms` means that 95 of 100 requests took 1.2 ms or less |
| Response | Time until the visitor had the answer, including your application |
| The two bars | Requests and blocked requests over time, with now on the right |
| Attack categories | What kind of attacks. `custom` are your own rules |
| Top IPs | Addresses with the most events |
| Most attacked paths | Pages that were attacked most |
| Rule performance | How often each rule matched, how many of those were blocked, and how many groups are [likely mistakes](false-positives-and-exceptions.md) |

When there is enough history, the numbers also show the change from the same time before.

One application, and another time:

```sh
rakitra-waf stats --app shop --since 1h
rakitra-waf stats --since 30d
```

An address with many events can be [denied](ips-and-countries.md#access-add). A rule with many matches and no blocks may be [ready to block](replay-and-readiness.md#readiness).

## Watch live

`--live` prints the numbers of each second, until you press Ctrl+C. Use it during a sale, or right after you switched to block.

```sh
rakitra-waf stats --live
rakitra-waf stats --live --app shop
```

With `--json`, each line is one second:

```console
$ rakitra-waf stats --live --json
{"time":1798566133000,"requests":12,"blocked":1,"flagged":0}
{"time":1798566134000,"requests":9,"blocked":0,"flagged":0}
```

## share

Makes a link with which someone without an account can watch the live traffic in a browser. First an admin has to [turn it on](../web/live-traffic.md#turn-it-on). The command asks for the 6-digit code of your authenticator app:

```console
$ rakitra-waf share --for 3d --as alex@example.com
6-digit code: 492817
Save this link now, it will not be shown again:

  https://waf.example.com/live#rws_...

It works until 2027-01-05 09:00, on the first device that uses it.
```

| Option | Meaning |
|---|---|
| `--for` | How long it works, such as `12h` or `7d`. 24 hours when you leave it out, 7 days at most |
| `--addresses` | How IP addresses of visitors are shown: `hidden`, `masked` (`203.0.113.x`, the default), or `full` |
| `--app` | Only this application. You can repeat it |
| `--as` | The admin whose code it is. Only needed on the server itself |
| `--code` | The code, for when you cannot be asked |

Everything else about links is in the web panel: [see, release, and withdraw them](../web/live-traffic.md#manage-links).

## Numbers for a monitoring system

[Metrics](notifications-metrics-and-syslog.md#metrics-status) gives the same numbers to Prometheus.

---

Previous: [False positives and exceptions in the CLI](false-positives-and-exceptions.md) · Next: [Replay and readiness in the CLI](replay-and-readiness.md)
