# Keys and commands in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

Press `?` on any screen to see its keys:

```text
┌ Help: Settings ──────────────────────────────────────────────────────────────────────────────┐
│ This screen                                                                                  │
│ Enter     details                                                                            │
│ f         filter                                                                             │
│ m         load older                                                                         │
│ x         export                                                                             │
│ /         search                                                                             │
│ Tab       switch tab                                                                         │
│                                                                                              │
│ Everywhere                                                                                   │
│ 1-6       Home, Applications, Activity, Protection, Server, Settings                         │
│ ↑↓ / j k  move between rows                                                                  │
│ Enter     open                                                                               │
│ Esc       back                                                                               │
│ Tab       switch tab                                                                         │
│ /         search the list                                                                    │
│ :         go somewhere or do something, e.g. app shop mode detect                            │
│ S         switch server                                                                      │
│ q         quit                                                                               │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Keys that work everywhere

| Key | What it does |
|---|---|
| `1` to `7` | Go to Home, Applications, Activity, Protection, Server, DNS, or Settings |
| `↑` `↓`, or `k` `j` | Move between rows, or scroll |
| `PgUp`, `PgDn` | Move a page |
| `Home`, `End` | Go to the first or last row |
| Enter | Open the selected row |
| Esc | Go back, or close a window |
| Tab, Shift+Tab | Next or previous tab |
| `/` | [Search the list](#search-a-list) |
| `:` | [Type a command](#the-command-palette) |
| `S` | [Go to another server](getting-started.md#go-to-another-server) |
| `?` | Show the keys of this screen |
| `q` | Quit |
| `Ctrl+C` | Quit, also from a form |

Capital letters are other keys than small letters: `S` switches the server, `s` often saves. While a window is open, only the keys at the bottom of that window work.

## Keys in a form

| Key | What it does |
|---|---|
| Tab, `↓` | Next field |
| Shift+Tab, `↑` | Previous field |
| `←` `→` | In a text: move the cursor. In a choice: previous or next option |
| Space | In a choice: next option |
| `Home`, `End` | Start or end of the text |
| Backspace, Delete | Remove a character |
| `Ctrl+U` | Empty the field |
| Enter | Send the form |
| Esc | Close the form without a change |

## Keys in an approval window

| Key | What it does |
|---|---|
| `↑` `↓` | Scroll |
| Enter | Apply the change |
| Esc | Cancel |
| `c` | Copy a secret or a command, when there is one |

## Search a list

1. Press `/`.
2. Type a part of what you look for, for example `sql`. The list gets shorter while you type.
3. Press Enter to keep the result and use the list, or Esc to see everything again.

Search only looks in the rows that are loaded. To look for older events, use the [filter](events.md#filter-the-list).

## The command palette

Press `:`, type a command, and press Enter. It is the fastest way to something you know by name.

```text
─ Home ─────────────────────────────────────────────────────────────────────────────────────────────────
 ◐ 1 application only records, without blocking  0.5 requests/s

 Requests                 Blocked                   Flagged                  Added delay  From the last
 104                      24                        13                       9.2 ms       24 hours
 Requests  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁
 Blocked   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▅

 ─ To do ─────────────────────────────────────────  ─ Top attacks ───────────────────────────────────
 > ⚑ Blocked by mistake? 1 to check                 Path traversal                         17 ███████
                                                    Login protection                       12 ████
                                                    Custom rules                            4 █
                                                    XSS                                     4 █
                                                    SQL injection                           3 █
                                                    Command injection                       2 █
                                                    Upload                                  1 █
                                                    Webshell                                1 █

 :
 app shop mode detect | ip block 203.0.113.9 --expires 24h | event RKT-… | backup | users

 [Enter] run  [Esc] close
```

### Commands that do something

| Command | What it does | Example |
|---|---|---|
| `app NAME` | Opens an application | `app shop` |
| `app NAME mode MODE` | Changes the mode to `detect`, `block`, or `off`. `protect` means the same as `block` | `app shop mode detect` |
| `ip block ADDRESS…` | Refuses one or more addresses | `ip block 203.0.113.9 --expires 24h` |
| `ip allow ADDRESS…` | Always lets them in | `ip allow 192.0.2.10 --app shop` |
| `event ID` | Opens an event by its block ID | `event RKT-6821-082E` |
| `rule ID` | Opens a rule | `rule sqli-001` |
| `reload` | Loads the configuration file again | `reload` |
| `q`, `quit`, `exit` | Quits | `q` |

`ip deny` means the same as `ip block`. After the addresses you can add:

| Option | Meaning |
|---|---|
| `--expires` | When it ends, such as `24h` or `7d` |
| `--app` | Only for this application |
| `--reason` | Why. Everything after it is the reason, so put it last |

```text
ip block 203.0.113.9 198.51.100.0/24 --app shop --expires 7d --reason Scanning the shop
```

Each change still shows the approval window first.

### Commands that go somewhere

| Screen | Type |
|---|---|
| Home | `home` |
| Applications | `applications`, `apps`, `app` |
| Events | `activity`, `events`, `event` |
| Incidents | `incidents`, `incident` |
| Blocked by mistake? | `mistakes`, `false-positive` |
| Exceptions | `exceptions`, `exception` |
| Statistics | `statistics`, `stats` |
| AI chat | `chat`, `ai chat` |
| Rules | `protection`, `rules`, `rule` |
| IPs and countries | `access`, `countries`, `ip` |
| API protection | `api`, `api protection` |
| Ready to block? | `readiness`, `ready` |
| Try a change | `replay`, `try` |
| Rule packages | `packages`, `feeds` |
| Security check | `server`, `doctor`, `security check` |
| Servers | `servers`, `cluster` |
| Monitoring | `monitoring`, `metrics` |
| Backup | `backup` |
| Updates | `updates`, `update` |
| Remote access | `remote access`, `panel` |
| DNS | `dns` |
| Users | `settings`, `users` |
| API tokens | `tokens`, `api tokens` |
| Notifications | `notifications` |
| AI Advisor | `advisor`, `ai advisor` |
| Data and privacy | `data`, `privacy` |
| Configuration | `configuration`, `config`, `history` |
| Audit log | `audit` |

## Symbols

| Symbol | Used for |
|---|---|
| `●` | Active, protected, or live |
| `◐` | Partly: only records, learning, or waiting |
| `○` | Off, ended, or not used |
| `✓` | Good |
| `⚠` | Better to look at this |
| `✕` | Something is wrong |
| `ℹ` | Information |
| `⊘` | Blocked |
| `⚑` | Flagged: recorded, but let through |

---

Previous: [Getting started with the TUI](getting-started.md) · Next: [Applications in the TUI](applications.md)
