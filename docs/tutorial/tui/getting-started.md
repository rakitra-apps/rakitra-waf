# Getting started with the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

The same topic for the [CLI](../cli/getting-started.md) and the [web panel](../web/getting-started.md).

## Open it on the server

```sh
sudo rakitra-waf tui
```

You do not sign in. On the server itself, the TUI uses the Unix socket of the service, which only root and the service user can open. You have all rights of an admin.

Your terminal needs at least 80 columns and 24 lines. From 121 columns, some lists show the details of the selected row next to them.

If you see an error about the connection, check that the service is running with `rakitra-waf status`, or read [Troubleshooting](../../troubleshooting.md).

## Open it for another server

This works after [remote access](#allow-other-computers) is on:

```sh
rakitra-waf tui --server https://waf.example.com
```

If you signed in before with [`rakitra-waf login`](../cli/getting-started.md#login), the TUI uses that session. Otherwise it shows a window named Sign in:

| Field | What to type |
|---|---|
| Email | The email address of your account |
| Password | Your password. It is not shown while you type |
| MFA code | The 6 digits from your authenticator app, or a recovery code |

Press Tab to go to the next field and Enter to sign in. `Ctrl+S` chooses another server, and `Ctrl+C` quits. The same window comes back when your session has ended. What you may do depends on the [role](../../concepts.md) of your account.

If the server uses its own certificate, run `rakitra-waf login` first. That command shows the fingerprint and asks if you trust it.

## Allow other computers

The web panel, the command line, and the TUI can only be used on the server itself until an admin allows more.

1. Press `5` for Server, and go to the tab Remote access.
2. Press `e`, and fill in the form:

   | Field | What to type |
   |---|---|
   | Domains | The name for the panel, such as `waf.example.com`. It has to point to this server |
   | Who may connect | IPs or networks, such as `203.0.113.0/24`. `everyone` allows all |
   | CDN or proxy | The addresses of [a CDN or proxy in front](../../installation/cdn.md). Empty if there is none |
   | Header with the visitor's IP | `x-forwarded-for` for most, `cf-connecting-ip` for Cloudflare |
   | Address | Empty for the HTTPS address of the proxy. Another IP and port needs a restart |
   | Certificate | Let's Encrypt is free and needs port 80 to be open to the internet. Or upload your own, name files on the server, or keep the present one |
   | Certificate file, Key file | Only for your own certificate, or for files on the server |

3. Look at the lines that change, and press Enter.

The tab then shows the address, who may connect, and how long the certificate is valid. `d` closes it again.

`v` opens the panel [in a VPN](../../installation/private-or-public.md#panel-only-in-the-vpn) by IP, without a certificate, and `x` closes it there. This is for the browser: the TUI on other computers needs HTTPS.

## The home screen

```text
─ Home ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
 ◐ 1 application only records, without blocking  0.0 requests/s

 Requests                     Blocked                       Flagged                      Added delay  From the last
 99                           19                            13                           18 ms        24 hours
 Requests  ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▁▁
 Blocked   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁█▆▁

 ─ To do ────────────────────────────────  ─ Top attacks ──────────────────────────  ─ Where attacks come from ────
 Nothing. Well done.                       Login protection              12 ███████  ID            1
                                           Path traversal                12 ███████
                                           Custom rules                   4 ██
                                           XSS                            4 ██
                                           SQL injection                  3 █
                                           Command injection              2 █
                                           Upload                         1 █
                                           Webshell                       1 █

 [Enter] open  [i] what first?  [p] period  [s] statistics  [?] help
```

The top line shows whether the server answers, your time zone, and who you are. The second line has the six sections. Below that, Home answers four questions:

| Part | What it tells you |
|---|---|
| First line | The state of all applications together, and the requests per second |
| Numbers | Requests, blocked, flagged, and the time that the inspection adds to 99 of 100 requests. The period is on the right |
| To do | What needs you now |
| Top attacks, Where attacks come from | The kinds of attacks and the countries that were seen most. Countries need a [location database](ips-and-countries.md#install-a-location-database) |

On a high terminal you also see the latest attacks.

The first line can say:

| Text | Meaning |
|---|---|
| `● Everything is protected` | All applications are in Protect mode and answer |
| `◐ 1 application only records, without blocking` | An application is in Detect mode |
| `○ 1 application is not protected` | An application is off |
| `✕ 1 application is not reachable` | Visitors get no answer |
| `ℹ No applications yet` | Add one with `2`, then `n` |

The list To do can contain these lines. Select one with `↑` `↓` and press Enter to go to the place where you solve it.

| Line | What Enter does |
|---|---|
| `+ Add your first application` | Starts the [wizard](applications.md#add-an-application) |
| `✕ shop does not answer` | Opens that application |
| `⚠ Certificate of shop ends in 9 days` | Opens that application |
| `⚑ Blocked by mistake? 1 to check` | Opens [Blocked by mistake?](false-positives-and-exceptions.md) |
| `✓ 3 rules can start to block` | Opens [Ready to block?](replay-and-readiness.md) |
| `ℹ The web panel has no account yet` | Shows how to make the first account |

| Key | What it does on Home |
|---|---|
| Enter | Opens the selected line |
| `i` | Asks the [AI Advisor](ai-advisor-and-chat.md) what to do first |
| `p` | Changes the period of the numbers |
| `s` | Opens [Statistics](statistics.md) |

## Move around

Press a number to go to a section, and Tab to go to the next tab inside it. `↑` and `↓` select a row, Enter opens it, and Esc goes back.

Try this:

1. Press `3`. You see Activity, with the tab Events.
2. Press `↓` a few times to select an event.
3. Press Enter. You see why the request was recorded.
4. Press Esc to go back to the list.
5. Press Tab four times. You are at Statistics.
6. Press `1` to go home, and `q` to quit.

The bottom line always shows the keys that work on this screen. `?` shows all of them with an explanation.

## Fill in a form

Many keys open a small window with fields. This one opens with `m` on an application:

```text
┌ Protection of shop ──────────────────────────────────────────────────────┐
│ > Attacks             < Protect: attacks are blocked >                   │
│   Reason                                                                 │
│   Turn back on after                                                     │
│                                                                          │
│ Turning protection off needs a reason, and ends by itself.               │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

- The `>` marks the field that you are in. `Tab` or `↓` goes to the next field, `↑` goes back.
- Type to fill in a text. `Ctrl+U` empties the field.
- A value between `<` and `>` is a choice. Change it with `←`, `→`, or space.
- The line at the bottom of the window explains the field.
- Enter sends the whole form, from any field. Esc closes it and changes nothing.

If something is wrong, a red line says what, and you can correct it.

## Approve a change

A change to the settings never happens at once. First you see what will change:

```text
┌ shop: ◐ Detect ──────────────────────────────────────────────────────────────────────────────────┐
│ --- active                                                                                       │
│ +++ new                                                                                          │
│ -mode: block                                                                                     │
│ +mode: detect                                                                                    │
│                                                                                                  │
│ ⚠ This change weakens protection:                                                                │
│   - application shop: mode block becomes detect                                                  │
│                                                                                                  │
│ Type shop to approve:                                                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
[↑↓] scroll  [Enter] apply  [Esc] cancel
```

Lines with `+` are new, and lines with `-` disappear. `↑` and `↓` scroll. Enter applies the change, and Esc cancels it.

This example switches `shop` from Protect to Detect. That weakens the protection, so Enter alone is not enough: you type the name `shop` first. This prevents mistakes.

For IPs, countries, and some other changes, the window also shows the effect on requests that were recorded earlier. It says `Calculating the impact…` while it works.

A secret that is shown once, such as a new token, appears in the same kind of window. Press `c` to copy it and Enter when you have saved it.

## Edit as text

Some keys, such as `e` on an application, open your text editor with YAML. The TUI uses the editor in the variable `VISUAL`, or else `EDITOR`, or else `vi`. To use nano:

```sh
EDITOR=nano rakitra-waf tui
```

With `sudo`, write `sudo EDITOR=nano rakitra-waf tui`.

Save the file and close the editor. The TUI then shows what changes and asks for approval. If you close it without a change, nothing happens. If the text has an error, a window named `Cannot be used yet` shows the line and the problem. Enter opens the editor again with your text, and Esc throws your text away.

## Go to another server

Press `S`. The field shows the server that you use now.

```text
┌ Switch server ───────────────────────────────────────────────────────────┐
│ > Server  /run/rakitra-waf/admin.sock                                    │
│                                                                          │
│ This server's Unix socket path, or https://name:port.                    │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

Type the address, for example `https://waf.example.com`, or the path of a socket on this computer, and press Enter.

## Colors

The TUI uses the colors that your terminal supports. Every color comes with a symbol and a word, so nothing depends on color alone. To turn colors off:

```sh
NO_COLOR=1 rakitra-waf tui
```

Times use the time zone of your computer. For another zone, start with `--time-zone Asia/Jakarta`.

---

Previous: [TUI tutorial](README.md) · Next: [Keys and commands in the TUI](keys-and-commands.md)
