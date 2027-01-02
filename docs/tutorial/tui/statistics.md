# Statistics in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

How much traffic there is, who attacks, and how fast requests are handled. Press `3`, then Tab four times, or `s` on Home. The same topic for the [CLI](../cli/statistics.md) and the [web panel](../web/statistics.md).

```text
─ Activity ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Events   Incidents   Blocked by mistake?   Exceptions  [Statistics]  AI chat
 How much traffic there is, who attacks, and how fast requests are handled.

 < 24 hours >  < all applications >
 Requests                     Blocked                       Flagged                      Added delay  From the last
 99                           19                            13                           18 ms        24 hours
 Requests  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁▁
 Blocked   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▆▁
 Added delay p50 0.144 ms, p95 1.2 ms, p99 18 ms   Response time p50 0.704 ms, p95 1.9 ms, p99 18 ms

 [Kinds of attacks]  Countries   Attackers   Pages   Rules
 > Login protection                                                   12 ████████████ 11 blocked
   Path traversal                                                     12 ████████████ 3 blocked
   Custom rules                                                        4 ████         2 blocked
   XSS                                                                 4 ████         2 blocked
   SQL injection                                                       3 ███          2 blocked
   Command injection                                                   2 ██           1 blocked
   Upload                                                              1 █            1 blocked
   Webshell                                                            1 █            1 blocked

 [←→] show  [p] period  [d] dates  [a] application  [l] live  [s] share  [Enter] events  [x] CSV  [X] JSON  [?] help
```

## The numbers

| Part | Meaning |
|---|---|
| `< 24 hours >` | The period |
| `< all applications >` | The application |
| Requests | All requests in this period |
| Blocked | Requests that were refused |
| Flagged | Requests that were recorded, but let through |
| Added delay | The time that Rakitra WAF adds to a request |
| Response time | The whole time until your application answered |
| The two rows of bars | Requests and blocked over time, from left to right |

`p50` is the time that half of the requests stayed below, `p95` is for 95 of 100, and `p99` is for 99 of 100. The number at the top is `p99`. In this example, 99 of 100 requests got at most 18 ms extra.

## The five lists

`←` and `→` go to another list. Each line shows how often something was found, and what part of it was blocked.

| List | What you see |
|---|---|
| Kinds of attacks | Such as SQL injection |
| Countries | Where attacks come from. Needs a [location database](ips-and-countries.md#install-a-location-database) |
| Attackers | The addresses with the most events, with their country and network |
| Pages | The pages that were attacked most, and in which application |
| Rules | The rules that matched most. `2 mistakes` means that someone marked events of this rule as a mistake |

```text
─ Activity ─────────────────────────────────────────────────────────────────────────────────────────────
  Events   Incidents   Blocked by mistake?   Exceptions  [Statistics]  AI chat
 How much traffic there is, who attacks, and how fast requests are handled.

 < 24 hours >  < all applications >
 Requests                 Blocked                   Flagged                  Added delay  From the last
 104                      24                        13                       9.2 ms       24 hours
 Requests  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁
 Blocked   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▅
 Added delay p50 0.144 ms, p95 1.2 ms, p99 9.2 ms

  Kinds of attacks   Countries  [Attackers]  Pages   Rules
 > 203.0.113.77                                               12 ████████████
   127.0.0.1                                                   8 ████████     ID
   203.0.113.9                                                 8 ████████
   192.0.2.21                                                  1 █
   192.0.2.22                                                  1 █
   192.0.2.23                                                  1 █
   192.0.2.24                                                  1 █
   192.0.2.31                                                  1 █
   192.0.2.32                                                  1 █
   192.0.2.33                                                  1 █

 [←→] show  [p] period  [d] dates  [a] application  [l] live  [s] share  [Enter] events  [x] CSV  [?] help
```

## Keys

| Key | What it does |
|---|---|
| `←` `→` | Goes to another list |
| `p` | Changes the period: 1 hour, 24 hours, 7 days, or 30 days |
| `d` | [Chooses dates](#choose-dates) |
| `a` | Goes to the next application, and at the end back to all |
| `l` | [Shows live traffic](#watch-live-traffic), and stops it |
| `s` | [Makes a link](#share-the-live-traffic) to the live traffic |
| Enter | Shows the events behind the selected line |
| `r` | In the list Rules: opens the selected rule |
| `x` | Exports the numbers over time as CSV |
| `X` | Exports everything as JSON |

## Choose dates

```text
┌ Choose dates ────────────────────────────────────────────────────────────┐
│ > From                                                                   │
│   To                                                                     │
│                                                                          │
│ A date, e.g. 2027-01-31.                                                 │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

Type dates as year, month, and day, such as `2026-12-01`. The last day is included. Press `p` to go back to a normal period.

## Watch live traffic

Press `l`. A line shows the requests of each second, and the number on the right is the last second. Use it during a sale, or right after a change.

```text
─ Activity ─────────────────────────────────────────────────────────────────────────────────────────────
  Events   Incidents   Blocked by mistake?   Exceptions  [Statistics]  AI chat
 How much traffic there is, who attacks, and how fast requests are handled.

 < 24 hours >  < all applications >
 Requests                 Blocked                   Flagged                  Added delay  From the last
 104                      24                        13                       9.2 ms       24 hours
 Requests  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁
 Blocked   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▅
 Added delay p50 0.144 ms, p95 1.2 ms, p99 9.2 ms
 ● Live ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁▁▁▁▁▁▁▁▁▁▁▁▁ 0/s

 ...
 [←→] show  [p] period  [d] dates  [a] application  [l] live  [s] share  [Enter] events  [x] CSV  [?] help
```

## Share the live traffic

`s` makes a link with which someone without an account can watch the requests in a browser. First an admin has to [turn it on](../web/live-traffic.md#turn-it-on) in the web panel or the configuration file.

1. Press `s`.
2. Fill in how long the link works, how IP addresses are shown, and for which applications.
3. On the server itself, also type your email. Then type the code from your authenticator app and press Enter.
4. Confirm. The link is shown once, and works on the first device that uses it.

Everything else about links is in the web panel: [see, release, and withdraw them](../web/live-traffic.md#manage-links).

## Export

`x` and `X` ask for the name of a new file on this server. The CSV file has the columns `time`, `requests`, `blocked`, `flagged`, `error_4xx`, and `error_5xx`. You can open it in a spreadsheet program.

## Find who attacks you most

1. Press `3`, and Tab four times.
2. Press `p` until the period is 7 days.
3. Press `→` twice to go to Attackers.
4. Select the first line and press Enter. You see what this visitor did.
5. Open an event and press `b` to block the address.

---

Previous: [False positives and exceptions in the TUI](false-positives-and-exceptions.md) · Next: [Replay and readiness in the TUI](replay-and-readiness.md)
