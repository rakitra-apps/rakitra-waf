# Configuration and history in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

All settings of this server are in one file. Every change, also one made in the panel or by hand, becomes a new version. You can always go back. Press `7`, then Tab five times. The same topic for the [CLI](../cli/configuration-and-history.md) and the [web panel](../web/configuration-and-history.md).

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users   API tokens   Notifications   AI Advisor   Data and privacy  [Configuration]  Audit log
 All settings of this server are in one file. Every change, also one made elsewhere, becomes a new version.
 You can always go back.

   VERSION       TIME        WHO                   WHY
 > 33 ● in use   30/12 00:49 uid 1000               turned the AI Advisor off
   32            30/12 00:49 uid 1000               turned the AI Advisor on
   31            30/12 00:48 uid 1000               revoked exception 2
   30            30/12 00:48 uid 1000               changed the expiry of exception 1
   29            30/12 00:43 alex (uid 1000)       changed application shop
   28            30/12 00:43 alex (uid 1000)       changed application shop
   27            30/12 00:40 alex (uid 1000)       Stricter
   26            30/12 00:40 alex (uid 1000)       turn off syslog
   25            30/12 00:40 alex (uid 1000)       set up syslog
   24            30/12 00:40 alex (uid 1000)       changed notification settings
 ...
 [Enter] what changed  [b] go back to it  [e] edit as text  [i] use a file  [r] load file again  [?] help
```

The columns are the number of the version, the time, who made it, and why. `● in use` marks the active one.

| Key | What it does |
|---|---|
| Enter | [Shows what a version changed](#see-what-changed) |
| `b` | [Goes back to this version](#undo-a-mistake) |
| `e` | [Edits all settings as text](#edit-everything-as-text) |
| `i` | [Uses a file](#use-a-file) |
| `r` | [Loads the file again](#load-the-file-again) |
| `/` | Searches the list |

## See what changed

Select a version and press Enter. `+` is new and `-` was removed.

```text
─ Settings › Version 29 ────────────────────────────────────────────────────────────────────────────────
 @@ -105,7 +105,7 @@
          learn: true
          mode: detect
      login_protection:
 -      - { name: login, path: /login, attempts: 3, failure_status: [401, 403], lock_seconds: 900,
 methods: [POST], mode: detect, seconds: 600 }
 +      - { name: login, path: /login, attempts: 3, failure_status: [401, 403], lock_seconds: 900,
 methods: [POST], mode: block, seconds: 600 }
  geoip:
    country: /var/lib/rakitra-waf/geoip/country.mmdb
  logging:

 Exceptions at that time
 exception 2: shop POST /admin/articles/* rules xss-001 in body:content, until 2027-01-28 17:40 UTC
 exception 1: shop GET /checkout rules traversal-001 in query:note, until 2027-01-28 17:40 UTC

 [Tab] whole file  [x] export  [b] go back to it  [Esc] back  [?] help
```

Below the changes are the exceptions that were active at that time.

| Key | What it does |
|---|---|
| Tab | Shows the whole file, or only the changes again |
| `x` | Writes this version to a new file, such as `rakitra-waf-29.yaml` |
| `b` | Goes back to this version |

## Undo a mistake

After a change of this morning, customers cannot pay.

1. Press `7`, then Tab five times. Find the version of this morning and press Enter to check that it is the right one.
2. Press Esc. Select the version before it, which still worked.
3. Press `b`. Read what changes. If this weakens protection, type the word that the window asks for.
4. Press Enter. The old settings work right away, as a new version at the top of the list.

[Exceptions](false-positives-and-exceptions.md) go back too. Those that you made later end, and those that you ended return, unless their time is over. The lists of IPs and countries, users, and tokens do not change.

## Edit everything as text

Press `e`. The whole configuration opens in [your editor](getting-started.md#edit-as-text). Save the file and close the editor. A mistake is shown with its line. If everything is right, you see the changes and approve them. [Configuration](../../configuration/README.md) explains every setting.

## Use a file

Press `i` when you have a complete configuration in a file, for example from a test server.

```text
┌ Use a file ──────────────────────────────────────────────────────────────┐
│ > File                                                                   │
│   Why                                                                    │
│                                                                          │
│ A complete configuration in YAML.                                        │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

Why is shown in the history and helps you to find this version later. The file replaces all settings, and the TUI shows the difference first.

## Load the file again

If you edited `/etc/rakitra-waf/rakitra-waf.yaml` with another program, press `r`, or type `:reload`.

```text
┌ Load the configuration file again ───────────────────────────────────────────────────────────────┐
│ Do this after someone changed the file outside of this program. No connection is dropped. If     │
│ the file has a mistake, the old settings stay in use.                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
[↑↓] scroll  [Enter] apply  [Esc] cancel
```

No connection is dropped. If the file has a mistake, the old settings stay in use and you see what is wrong.

---

Previous: [Updates in the TUI](updates.md) · Next: [Security check and cluster in the TUI](security-check-and-cluster.md)
