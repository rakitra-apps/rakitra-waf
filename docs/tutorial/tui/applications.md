# Applications in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

An application is one website or API behind Rakitra WAF. Press `2` to see them all. The same topic for the [CLI](../cli/applications.md) and the [web panel](../web/applications.md).

## The list

```text
─ Applications ─────────────────────────────────────────────────────────────────────────────────────────────────────
 The websites and APIs that Rakitra WAF protects.

   NAME                    DOMAIN                                         PROTECTION SERVERS    REQ/S   BLOCKED 24H
 > blog                    blog.example.com                               ◐ Detect   ● 1 up         0.0           0
   shop                    shop.example.com                               ● Protect  ● 1 up         0.0          19

 [Enter] open  [n] add  [m] protection  [t] is it working?  [d] delete  [/] search  [?] help
```

| Column | Meaning |
|---|---|
| NAME | The short name that you chose |
| DOMAIN | The first domain. `+2` means that there are two more |
| PROTECTION | `● Protect` blocks attacks, `◐ Detect` only records them, `○ Off` inspects nothing. `✕ Offline` means that visitors get no answer |
| SERVERS | `● 1 up` means that the application answers. `✕ 1 of 2` means that one of two servers works |
| REQ/S | Requests per second now. Hidden on a narrow terminal |
| BLOCKED 24H | Requests blocked in the last 24 hours |

| Key | What it does |
|---|---|
| Enter | [Opens the settings](#the-settings-of-an-application) |
| `n` | [Adds an application](#add-an-application) |
| `m` | [Changes the protection](#change-the-protection) |
| `t` | [Tests whether it works](#test-whether-it-works) |
| `d` | [Deletes it](#delete-an-application) |
| `/` | Searches the list |

## Add an application

In this example a documentation website runs on this server at port 3000. Visitors will use `docs.example.com`.

Press `2`, then `n`. The wizard has five steps. Enter goes to the next step, and Esc goes back one step.

### Step 1: Address

```text
─ Applications › Add application ───────────────────────────────────────────────────────────────────────
 1 Address   2 Built with   3 HTTPS   4 Protection   5 Go live

 Where is your application?
 Rakitra WAF stands between your visitors and your application. It needs to know both sides.

   Domain                 docs.example.com
   Application address    127.0.0.1:3000
 > Name in these screens  docs
   Use HTTP/2             < No >
   CDN or proxy

 Only you see it. Lowercase letters, numbers, and hyphens. It cannot be changed later.

 [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | What to type | Example |
|---|---|---|
| Domain | What visitors type in their browser. Separate several with commas | `docs.example.com` |
| Application address | Where the application runs now: `host:port`, `http://host`, or `https://host`. Separate several with commas | `127.0.0.1:3000` |
| Name in these screens | Lowercase letters, numbers, and hyphens. It cannot be changed later | `docs` |
| Use HTTP/2 | To talk to the application. Only for gRPC | No |
| CDN or proxy | IP addresses or ranges of Cloudflare or another proxy in front of this server. Leave it empty if visitors come directly, or if your [DNS provider](dns.md) is connected: its proxy is added for you | empty |

### Step 2: Built with

```text
─ Applications › Add application ───────────────────────────────────────────────────────────────────────
 ✓ Address   2 Built with   3 HTTPS   4 Protection   5 Go live

 What is it built with? (optional)
 Rakitra WAF protects every website and API, in any language or framework. If you tell what yours is
 built with, it also watches the files and pages that attackers look for there.

 > Built with  < General site >

 Not listed? Choose General site. Every application is protected.

 Does your application answer?
 ✓ 127.0.0.1:3000: connected (HTTP 200, 21 ms)

 Also watched for:
 Secret and backup files

 [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] previous step
```

Meanwhile the wizard tries to connect to your application. `✓ connected` with an HTTP status means that it answers. If it does not answer, you can still go on, but check the address. The line can also say what the application looks like, such as WordPress.

Choose what your application is built with using `←` and `→`. This adds rules for files and pages that attackers look for in that kind of software. They only record at first. If it is not in the list, choose General site. [Profiles](../cli/applications.md#profiles) lists all choices.

### Step 3: HTTPS

```text
─ Applications › Add application ───────────────────────────────────────────────────────────────────────
 ✓ Address   ✓ Built with   3 HTTPS   4 Protection   5 Go live

 How should the connection be secured?
 HTTPS needs a certificate. Rakitra WAF can get one for you and renew it.

 > Certificate       < No HTTPS >
   Email
   Accept terms      < No >
   Certificate file
   Key file

 Without HTTPS only for tests, or when a CDN takes care of it. More choices appear when the
 configuration file has `proxy.listen_tls`.

 Does your application answer?
 ✓ 127.0.0.1:3000: connected (HTTP 200, 21 ms)

 [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] previous step
```

| Field | What to choose or type |
|---|---|
| Certificate | No HTTPS, Free and automatic (Let's Encrypt), or I already have a certificate. The last two only appear when the server listens for HTTPS, with [`proxy.listen_tls`](../../configuration/server.md) |
| Email | For Let's Encrypt. Optional, for warnings about your certificate |
| Accept terms | For Let's Encrypt. Choose Yes after you read the terms |
| Certificate file | For your own certificate. The path of a PEM file on this computer, with its intermediates |
| Key file | For your own certificate. The path of the private key |

### Step 4: Protection

```text
─ Applications › Add application ───────────────────────────────────────────────────────────────────────
 ✓ Address   ✓ Built with   ✓ HTTPS   4 Protection   5 Go live

 What should happen to attacks?
 You can change this at any moment, and it takes effect right away.

 > Attacks  < Block attacks now >

 Block: requests with a clear attack never reach your application. Record: nothing is blocked, but you
 see what would have been. Good for a busy site.

 Does your application answer?
 ✓ 127.0.0.1:3000: connected (HTTP 200, 21 ms)

 [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] previous step
```

`Block attacks now` refuses clear attacks from the first request. `Only record at first` blocks nothing and shows what would have been blocked. For a website with visitors, start with recording and switch after about a week.

### Step 5: Go live

Press Enter. You see everything that will be added to the configuration file. Press Enter again to apply it.

Then a window with the title `Point your domain to this server` explains the last step. At the company where you bought your domain, change the A record of `docs.example.com` to the address of this server, and the AAAA record for IPv6. Until then, visitors still go straight to your application.

## Test whether it works

Select the application and press `t`.

```text
┌ Is shop working? ──────────────────────────────────────────────────────────────────────┐
│ ✕ DNS shop.example.com: not found                                                      │
│ ✓ Front page: The application answered (HTTP 200) (40 ms)                              │
│ ✓ Sample attack: The sample attack was blocked (22 ms)                                 │
│                                                                                        │
│                                                                                        │
│                                                                                        │
│                                                                                        │
│                                                                                        │
│                                                                                        │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
[r] repeat  [Esc] close
```

| Line | What is tested |
|---|---|
| DNS | Whether the domain points to this server. `ℹ` with an address means that it points to another address. That is right if a CDN or router is in front |
| Front page | Whether the application answers through Rakitra WAF |
| Sample attack | Whether a harmless sample attack is recognized, and blocked in Protect mode |

`r` repeats the test and Esc closes it. The test sends real requests to the front page, and the sample attack shows up as an event.

In this example the domain does not exist yet, so the DNS line has a `✕`. The other two lines show that the protection already works.

## Change the protection

Press `m` in the list, or on any settings tab of the application.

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

| Field | Meaning |
|---|---|
| Attacks | Protect: attacks are blocked. Detect: attacks are only recorded. Off: nothing is inspected |
| Reason | Needed to turn the protection off |
| Turn back on after | Needed to turn the protection off, such as `2h`. The old mode returns by itself |

Example: your developer needs the protection of `shop` off for two hours.

1. Press `2`, select `shop`, and press `m`.
2. Press `→` until Attacks says Off.
3. Press `↓`, and type `Testing the new checkout`.
4. Press `↓`, and type `2h`.
5. Press Enter. Read what changes, type `shop`, and press Enter.

The Overview tab then has a line Paused with the time that the protection returns.

## The settings of an application

Press Enter on an application. The settings are divided over nine tabs. Tab and Shift+Tab move between them.

```text
─ Applications › shop ──────────────────────────────────────────────────────────────────────────────────
 [Overview]  Connection   HTTPS   Detection   Limits and logins   Bots   API protection  ›

 Protection    ● Protect
 Domains       shop.example.com
 Application   127.0.0.1:3000   ● Answers, busy with 0 requests
 HTTPS         ⚠ No HTTPS, the connection is not encrypted
 Requests/s    0.2
 Blocked       24 in 24 hours

 Can these start to block?
 ◐ Still collecting  Broken body
 ◐ Still collecting  Secret and backup files

 [m] protection  [t] is it working?  [n] DNS  [e] edit as text  [c] duplicate  [d] delete  [?] help
```

| Tab | What is there |
|---|---|
| Overview | The state now |
| Connection | [Domains and servers](#connection) |
| HTTPS | [Certificate](#https) |
| Detection | [Mode, threshold, and limits](#detection) |
| Limits and logins | [Rate limits and login protection](bots-limits-and-gate.md#limit-how-much-one-visitor-can-ask) |
| Bots | [Browser check, waiting room, and more](bots-limits-and-gate.md#check-for-a-real-browser) |
| API protection | [Address list, GraphQL, gRPC, and WebSocket](api-protection.md#all-settings) |
| Sign-in gate | [Sign-in page, IPs, and countries](bots-limits-and-gate.md#put-a-sign-in-page-in-front) |
| Block page | [What a refused visitor sees](#block-page) |

The part `Can these start to block?` on Overview shows the first rules that only record, and whether they are [ready](replay-and-readiness.md).

### How to change a setting

You work on a draft. Nothing happens to your visitors until you save.

1. Select a setting with `↑` `↓`. The line below the list explains it.
2. For a value between `<` and `>`, press `←` or `→`. For another value, press Enter, type it, and press Enter.
3. The title now says `(not saved yet)`. Change more settings if you want, also on other tabs.
4. Press `v` to see [who would be blocked](#who-would-be-blocked), if you are not sure.
5. Press `s`. Read what changes, and press Enter to apply it.

```text
┌ Largest whole request ───────────────────────────────────────────────────┐
│ Files included. Raise it for large uploads.                              │
│                                                                          │
│ > Largest whole request  8 MB                                            │
│                                                                          │
│ For example 64 KB or 10 MB.                                              │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Kind of value | How to type it |
|---|---|
| Time | `90 seconds`, `10 minutes`, `2 hours` |
| Size | `64 KB`, `10 MB` |
| Number | `100` or `1,000` |
| List | Separate with commas. Empty the field to remove all |
| Text | Empty the field to use the default |

Esc with an unsaved draft asks `Discard changes`. Choose Yes to throw the draft away. If someone else changed the same application meanwhile, a warning says so. Discard your draft, open the application again, and repeat your change.

### Keys on every settings tab

| Key | What it does |
|---|---|
| `←` `→` | Changes a choice |
| Enter | Edits the selected setting |
| `s` | Reviews and saves the draft |
| `v` | Shows who would be blocked with the draft |
| `e` | Opens the whole application as YAML [in your editor](getting-started.md#edit-as-text) |
| `m` | Changes the protection right away |
| `t` | Tests the application. On Connection, with an address selected, it tests that address |
| Esc | Back to the list |

On Overview there are three more: `c` [duplicates](#duplicate-an-application) and `d` [deletes](#delete-an-application) the application, and `n` shows its [DNS records](dns.md#dns-records-of-an-application).

### Connection

```text
─ Applications › shop ──────────────────────────────────────────────────────────────────────────────────
  Overview  [Connection]  HTTPS   Detection   Limits and logins   Bots   API protection  ›

 > Domains                        shop.example.com
   Application address            127.0.0.1:3000   ● Answers, weight 1
   How to divide the work         < In turns >
   Check servers regularly        < No >
   Trusted proxies                127.0.0.0/8
   Header with the visitor's IP   x-forwarded-for
   Allow WebSocket                < Yes >
   Use HTTP/2                     < No >
   Longest wait to connect        5 seconds
   Longest silence in an answer   1 minute
   Verify its certificate         < Yes >
   Name in its certificate        -
   Certificate authority          -

 The names visitors use. Requests for any other name are refused.

 [←→] change  [Enter] edit  [n] add address  [t] test  [d] remove  [v] who would be blocked  [?] help
```

| Setting | Meaning |
|---|---|
| Domains | The names visitors use. Requests for any other name are refused |
| Application address | Where good requests are sent. There is a line for each server. `● Answers`, `✕ Does not answer`, or `? Not used yet` |
| How to divide the work | With several servers. In turns, Least busy, or Same server, which keeps each visitor on the same one |
| Check servers regularly | Visits each server regularly. A server that stops responding gets no visitors until it is back |
| Page to visit | For the regular check. A light page that always works, such as `/health` |
| Check every | Time between two checks |
| Wait for an answer | How long one check may take |
| Failures before it is out | Failed checks in a row before a server gets no visitors |
| Trusted proxies | Addresses of a CDN or proxy in front of this server. Without them, all visitors seem to have the address of that proxy |
| Header with the visitor's IP | Most proxies use `x-forwarded-for`. Cloudflare also sends `cf-connecting-ip` |
| Allow WebSocket | For live updates, such as chat and notifications |
| Use HTTP/2 | Needed for gRPC. Leave it off for ordinary websites |
| Longest wait to connect | After this time a server counts as not answering |
| Longest silence in an answer | Make this longer for slow reports or exports |
| Verify its certificate | For an application over `https://`. If this is off, someone on the network between the servers can pretend to be your application |
| Name in its certificate | If it differs from the address |
| Certificate authority | Your own authority: the path of a PEM file on the server |

The four settings below `Check servers regularly` only appear when it is on.

Add a second server with `n`:

```text
┌ Application address ─────────────────────────────────────────────────────┐
│ > Address                                                                │
│   Weight           1                                                     │
│   Only as a spare  < No >                                                │
│                                                                          │
│ host:port, http://host, or https://host                                  │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Address | `host:port`, `http://host`, or `https://host` |
| Weight | Share of the traffic compared with the others. A server with weight 5 gets five times as many requests as one with weight 1 |
| Only as a spare | It gets visitors only when the others are down |

Example: share the work of `shop` between two servers.

1. Open `shop` and press Tab until you are at Connection.
2. Press `n`, type `10.0.0.12:3000`, and press Enter.
3. Select the new line and press `t`. A window tells whether it answers.
4. Select `Check servers regularly` and press `→`, so that it says Yes.
5. Select `Page to visit`, press Enter, type `/health`, and press Enter.
6. Press `s`, and then Enter.

To change an address, select it and press Enter. To remove it, press `d` and save.

### HTTPS

```text
─ Applications › shop ──────────────────────────────────────────────────────────────────────────────────
  Overview   Connection  [HTTPS]  Detection   Limits and logins   Bots   API protection  ›

 > HTTPS                          < Off >

 Shows browsers that this really is your website, and encrypts what visitors send.

 [←→] change  [Enter] edit  [u] upload certificate  [v] who would be blocked  [s] save  [?] help
```

| Setting | Meaning |
|---|---|
| HTTPS | Off or On. The other settings appear when it is on |
| Certificate | Your own files, or Free and automatic (Let's Encrypt) |
| Certificate file, Key file | PEM files on the server that another program, such as certbot, keeps up to date |
| Send visitors to HTTPS | Someone who opens `http://` ends up at `https://` |
| Browsers remember HTTPS | HSTS. Browsers refuse plain HTTP for a year, and you cannot take that back quickly. Turn it on when HTTPS has worked well for a while |
| Oldest TLS version | TLS 1.2 or TLS 1.3. TLS 1.3 is stricter, but very old browsers cannot use it |

For a free certificate:

1. Make sure that the domain points to this server.
2. Set HTTPS to On, and Certificate to `Free and automatic (Let's Encrypt)`.
3. Press `s`. The first time, a window asks for an email address, which is optional, and for Accept terms. Choose Yes and press Enter.
4. Press `s` again to review the changes, and Enter to apply them.

For a certificate that you already have, press `u`. Type the path of the certificate file and of the key file on your computer. The contents are copied to the server, and the key is never shown again. Then press `s`.

### Detection

```text
─ Applications › shop ──────────────────────────────────────────────────────────────────────────────────
  Overview   Connection   HTTPS  [Detection]  Limits and logins   Bots   API protection  ›

 > Protection                     < Protect >
   Points needed to block         4
   When inspection fails          < Refuse the request >
   Largest whole request          8 MB
   Largest without files          1 MB
   Largest web address (URL)      32 KB
   Largest headers together       16 KB
   Start of an answer             256 KB
   Number of headers              100
   Number of form fields          1,000
   Levels in JSON and XML         32
   Inspection time (ms)           250
   Rule                           ● Block  SQL and NoSQL injection
   Rule                           ● Block  Cross-site scripting
   Rule                           ● Block  Command and code execution
   Rule                           ● Block  Path traversal
   Rule                           ● Block  Server-side request forgery
   Rule                           ● Block  XML external entity
   Rule                           ● Block  LDAP injection
   Rule                           ● Block  XPath injection

 Protect blocks attacks. Detect only records them. Off inspects nothing. Press m to change it right
 away.

 [←→] change  [Enter] edit  [n] exception for a page  [d] remove  [v] who would be blocked  [?] help
```

| Setting | Meaning |
|---|---|
| Protection | Protect, Detect, or Off. `m` does the same right away and can turn the protection back on by itself |
| Points needed to block | Every rule that matches adds points, usually 5. A lower number is stricter and stops more real visitors by mistake. 5 suits most applications |
| When inspection fails | Refuse the request, or Let the request through. The second is not recommended, because an attack that makes the inspection fail gets through too |
| Exception for a page | A stricter or softer mode for a part of the application. The first one that fits a request counts |
| Largest whole request | Files included. Raise it for large uploads |
| Largest without files | Forms, JSON, and other text |
| Largest web address (URL) | Path and query together |
| Largest headers together | Size of the headers |
| Start of an answer | How much of an answer is inspected. Only used by rules that inspect answers |
| Number of headers | Most headers in one request |
| Number of form fields | Most fields in one request |
| Levels in JSON and XML | How deep values may be nested |
| Inspection time (ms) | Longest time to inspect one request |
| Rule | A rule that watches this application. Enter opens it. `✓ safe to block` means that it is ready |

A request beyond a limit cannot be inspected completely, so Protect refuses it. Raise a limit when real visitors run into it.

Press `n` for an exception for a page:

```text
┌ Exception for a page ────────────────────────────────────────────────────┐
│ > Page                                                                   │
│   Method                                                                 │
│   Mode                  < Detect: only record >                          │
│   Other for some rules                                                   │
│                                                                          │
│ Starts with /. End with * for everything below it, e.g. /admin/*.        │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Page | Starts with `/`. End with `*` for everything below it, such as `/admin/*` |
| Method | Such as `POST`. Empty means all |
| Mode | Same as the application, Detect, Protect, or Off |
| Other for some rules | Another mode for single rules, such as `sqli-001=block, xss-002=off`. Optional |

Example: editors write HTML below `/admin/articles/`, and that looks like cross-site scripting. Type `/admin/articles/*` as Page, choose `Same as the application`, and type `xss-001=detect` in the last field. All other rules keep blocking there.

For a single value that was blocked by mistake, an [exception from an event](false-positives-and-exceptions.md) is smaller and ends by itself.

### Block page

```text
─ Applications › shop ──────────────────────────────────────────────────────────────────────────────────
 ‹  HTTPS   Detection   Limits and logins   Bots   API protection   Sign-in gate  [Block page]

 > Title                          -
   Message                        -
   Contact                        -
   Logo                           -
   HTTP status                    403
   Custom HTML                    default
   Custom JSON                    default

 What a visitor sees when a request is refused. Sometimes that is a real visitor.

 [←→] change  [Enter] edit  [p] preview  [v] who would be blocked  [s] save  [?] help
```

| Setting | Meaning |
|---|---|
| Title | The heading of the page |
| Message | The text below it |
| Contact | An email address, a link, or other text. Visitors can send you the block ID, and you look it up under Activity |
| Logo | PNG, JPEG, WebP, or SVG, up to 32 KB. Enter asks for the path of the file |
| HTTP status | 403 is usual. 404 hides that the page exists |
| Custom HTML | Replaces the whole page with your own. Enter opens your editor |
| Custom JSON | For apps and scripts that ask for JSON. Enter opens your editor |

Press `p` to see the page before you save. A terminal cannot show a web page, so the TUI writes it to a file, by default `rakitra-waf-block.html`. Open that file in a browser.

Example: set Title to `This request was stopped`, Contact to `help@example.com`, press `p` and look at the page, then press `s`.

### Who would be blocked

`v` on a settings tab tries your draft on requests that were recorded earlier. Nothing is sent to your application. The screen says how many would be blocked now, how many would no longer be blocked, and shows an example of each. [Replay](replay-and-readiness.md#read-the-result) explains every number.

## Duplicate an application

Press `c` on Overview. This helps when you have a second application that needs the same settings.

```text
┌ Duplicate shop ──────────────────────────────────────────────────────────┐
│ Other settings are copied. Rules that apply only to shop are not.        │
│                                                                          │
│ > Name                                                                   │
│   Domain                                                                 │
│   Upstream  127.0.0.1:3000                                               │
│                                                                          │
│ Lowercase letters, numbers, and hyphens. Cannot be changed later.        │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

Type the new Name, Domain, and Upstream, which is the address of the application. The other settings are copied. Rules that apply only to the first application are not. If the first application is not in Protect mode, the copy starts in Detect mode.

## See and unlock visitors

[Login protection](bots-limits-and-gate.md#protect-a-login) locks someone out after too many wrong passwords. To let them in earlier, open the tab `Limits and logins`, select `Locked out now`, and press Enter. See [Unlock a visitor](bots-limits-and-gate.md#unlock-a-visitor).

## Delete an application

Press `d` in the list or on Overview. Visitors cannot open this application through this server anymore. The application itself is not touched. Type its name and press Enter.

Deleted by mistake? Go back to an earlier version in [Configuration and history](configuration-and-history.md). [DNS records](dns.md#dns-records-of-an-application) that you removed too do not come back with it.

---

Previous: [Keys and commands in the TUI](keys-and-commands.md) · Next: [Rules in the TUI](rules.md)
