# Applications in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

An application is one website or API behind Rakitra WAF. Choose Applications in the menu. The same topic for the [CLI](../cli/applications.md) and the [TUI](../tui/applications.md).

Everyone can look. An operator can change the protection. Only an admin can add an application or change other settings.

## The list

Each application is a card with its name, domain, and protection, and these numbers:

| On the card | Meaning |
|---|---|
| `Protect`, `Detect`, `Off` | Attacks are blocked, only recorded, or not looked for |
| `Requests now` | Requests per second |
| `Blocked, 24 hours` | Blocked requests in the last 24 hours |
| `Servers online` | `1 of 2` means that one of two servers of this application works |
| `Certificate` | Until when it is valid, `No HTTPS`, or `✕ No certificate yet` |
| `⚠ Protection is off until …` | Someone turned the protection off for some time |
| `✕ 127.0.0.1:3000 does not respond.` | Visitors get no answer from this server |

Above the list are:

| Control | What it does |
|---|---|
| `Search applications` | Finds an application by name or domain |
| `Show` | `All`, `Protect`, `Detect`, or `Needs attention` |
| `+ Add application` | Starts the wizard |

Select a card to open the application.

## Add an application

In this example your shop runs on this server at port 3000, and visitors use `shop.example.com`. Nothing changes on your server until you confirm at the end.

1. Choose `+ Add application`.
2. **Address.** Fill in:

   | Field | What to type |
   |---|---|
   | Domain | `shop.example.com`. Press Enter to add more, for example `www.shop.example.com` |
   | Address of your application | Where the application really runs, as seen from this server: `127.0.0.1:3000`. `Test` checks whether it answers. `Runs on more than one server? Add another address` adds a line |
   | Name in this panel | `shop`. Only you see it. It cannot be changed later |
   | Where your domains lead | Only with a connected [DNS provider](dns.md#dns-records-of-an-application). It shows the records that will be made. With Cloudflare, choose `Through the proxy of your DNS provider` or `Straight to this server` |
   | Do visitors come through a CDN or another proxy first? | Only asked when no connected provider has your domain. Choose `No, directly` if you do not know what a CDN is. With `Yes, through a CDN or proxy`, type the addresses that your provider publishes |
   | Talk to the application over HTTP/2 | Only for gRPC |

   `What can I protect, and what not?` explains which kinds of applications work. Choose `Continue`.

3. **Built with.** This is optional. `Find out` looks at your application, and `Use WordPress` or another name takes over what it found. You can also use `Search technologies`, or choose `Not listed, or I do not know`. The choice adds rules for files and pages that attackers look for there. They only record at first. Choose `Continue`.
4. **HTTPS.** Choose where the [certificate](#https) comes from, and choose `Continue`. If HTTPS cannot be chosen, the page tells what to change on the server.
5. **Protection.** `Block attacks now` refuses clear attacks from the first request. `Only record at first` blocks nothing and shows what would have been. For a busy site, start with recording.
6. The Summary on the page shows how it will work. Choose `Review and add`, read the changes, and choose `Apply`.
7. **Go live.** The page shows the DNS records to make at the company where you bought the domain: type A, and AAAA if this server has an IPv6 address, with the public address of this server as value. Until then, visitors still go straight to your application. With a [DNS provider](dns.md#dns-records-of-an-application) connected, the first page asks about them, and they are made now. A change can take a few minutes up to a day.
8. Choose `Open application`, and then [test it](#is-it-working).

`Back` goes to the previous step without losing what you typed. `Cancel` stops, and nothing is added.

## The page of an application

The menu of an application has these sections:

| Group | Section | What is there |
|---|---|---|
| | Overview | [The state now](#overview) |
| Setup | Connection | [Domains and servers](#connection) |
| Setup | HTTPS | [Certificate](#https) |
| Protection | Detection | [Sensitivity, exceptions for pages, and limits](#detection) |
| Protection | Limits and logins | [Rate limits and login protection](bots-limits-and-gate.md#limit-how-much-one-visitor-can-ask) |
| Protection | Bots | [Browser check, waiting room, and more](bots-limits-and-gate.md#check-for-a-real-browser) |
| Protection | API protection | [Address list, GraphQL, gRPC, and WebSocket](api-protection.md#all-settings) |
| Visitors | Sign-in gate | [A sign-in page in front](bots-limits-and-gate.md#put-a-sign-in-page-in-front) |
| Visitors | Block page | [What a refused visitor sees](#block-page) |

The domain at the top opens your website in a new tab.

### How to change a setting

1. Change what you want, also in other sections. A bar appears with `You have changes that are not applied yet`.
2. Fill in `Change note` if you like. It helps to find this change in the [history](configuration-and-history.md).
3. Choose `Review changes`, and then `Apply`. `Discard` throws your changes away.

In a small window for one item, such as a rate limit, `Keep` puts it in your changes. It is not active until you apply them.

## Overview

`The way of a request` shows how a request goes from the visitor through your domain to your application, and what happens on the way.

### Is it working?

Choose `Test now`. The panel checks three things:

| Line | Good | Otherwise |
|---|---|---|
| `DNS shop.example.com` | `Points to this server` | `Points to` another address: make sure that it is the public address of this server, or a CDN in front of it. `Not found`: make a DNS record |
| `Normal visit` | The front page answers through Rakitra WAF | The text says what went wrong |
| `Sample attack` | A harmless sample attack was recognized. `View event` shows it | In Detect mode it is recorded, and also reaches your application |

`Test again` repeats it.

### Change the protection

`Protection mode` on Overview works right away and needs the role Operator.

1. Choose a Mode:

   | Mode | What it does |
   |---|---|
   | Protect | Attacks are stopped before they reach your application |
   | Detect | Attacks are only recorded. They still reach your application |
   | Off | Nothing is inspected. Only for a short time, to find a problem |

2. Type a Reason. The history shows it. It is optional, except for Off.
3. For Off, choose `Turn back on after`: 1 hour, 4 hours, 1 day, or 7 days. The old mode returns by itself.
4. Choose `Review changes`, and then `Apply`.

Example: your developer thinks that Rakitra WAF breaks the checkout. Choose Off with `1 hour` and the reason `Testing the checkout`. If the problem stays, the cause is somewhere else. If it goes away, look under [Blocked by mistake?](false-positives-and-exceptions.md) and choose Protect again.

### Ready to block?

This part lists the rules that only record in this application, and whether they are safe to block with. [Ready to block?](replay-and-readiness.md) has more about it.

### Latest events

The newest requests that a rule matched. `View all` opens [Events](events.md) for this application.

### Duplicate an application

`Duplicate` at the top makes a new application with the same settings. Fill in Domain, `Address of the application`, and `Name in this panel`, and choose `Review changes`. Rules that apply only to the first application are not copied.

### Delete an application

`Delete` at the top removes it. Visitors to its domain are refused immediately, and rules that apply only to this application are deleted too. The application itself is not touched. Type its name to continue. You can still restore everything from Settings, Configuration, except for [DNS records](dns.md#dns-records-of-an-application) that you chose to remove too.

## Connection

### Domains

The names visitors use. Type one and press Enter. Requests for any other name are refused.

With a connected [DNS provider](dns.md#dns-records-of-an-application), `Where your new domains lead` appears as soon as you add a name. It shows the records that this name has or needs, with the same choices as for a new application. They are only made or changed after you save.

### Your application

| Field or button | Meaning |
|---|---|
| Address | Where good requests are sent: `host:port`, `http://host`, or `https://host` |
| `Test` | Checks now whether it answers. `✓ 18 ms` is the time that it took |
| `✓ Online`, `✕ Does not respond` | How it is now |
| Weight | A server with weight 5 gets five times as many requests as one with weight 1 |
| Used | `Always`, or `Only when the others are down` |
| `+ Server` | Adds another server |
| `Remove` | Takes this server away |
| How to divide the work | `In turns`: each server gets its turn. `Least busy`: the next request goes to the server with the fewest requests. `Same server`: a visitor always returns to the same one, for applications that keep sessions in memory |

### Health check

Turn on `Check servers regularly`. A server that stops responding gets no visitors until it is back.

| Field | Meaning |
|---|---|
| Page to visit | A light page that always works, for example `/health` |
| Take a server out after | Failed checks in a row |
| Check every | Time between two checks |
| Wait for an answer | How long one check may take |

### CDN or proxy in front

Fill this in if visitors come through Cloudflare, a load balancer, or another proxy. Otherwise all of them seem to have the address of that proxy, and limits and blocks hit everyone at once.

| Field | Meaning |
|---|---|
| Trusted proxies | IP addresses or ranges of the CDN or proxy. Leave it empty when visitors connect directly |
| Header with the visitor's address | Most proxies use `x-forwarded-for`. Cloudflare also sends `cf-connecting-ip` |

### Connection to your application

The defaults suit most applications.

| Field | Meaning |
|---|---|
| Allow WebSocket | For live updates, such as chat and notifications |
| Use HTTP/2 | Needed for gRPC |
| Longest wait for a connection | After this time a server counts as not answering |
| Longest silence during an answer | Make this longer for slow reports or exports |
| Verify its certificate | For an address with `https://`. Without this, someone on the network between the servers can pretend to be your application |
| Name in its certificate | If it differs from the address |
| Your own certificate authority | Path to a PEM file on this server |

Example: share the work between two servers. Choose `+ Server`, type `10.0.0.12:3000`, and choose `Test`. Turn on `Check servers regularly`, type `/health` in `Page to visit`, and choose `Review changes`.

## HTTPS

`Certificate in use` shows the certificate that visitors get now, and until when it is valid.

| Choice | When |
|---|---|
| Automatic (Let's Encrypt) | Free. Rakitra WAF requests the certificate and renews it for you. The domain must point to this server, and port 80 must be reachable from the internet |
| Upload a certificate | You already have a certificate and its private key. You also replace it before it expires |
| Files on the server | Another program, such as certbot, keeps the files up to date |
| No HTTPS | Only for tests, or when a CDN in front already takes care of HTTPS |

For Let's Encrypt, tick `I accept Let's Encrypt terms of service`. Email is optional, for warnings about the certificate. For an upload, choose the Certificate and the Private key as PEM files. For files on the server, type their paths in `Certificate file` and `Key file`.

`How strict to be`:

| Setting | Meaning |
|---|---|
| Send visitors to HTTPS | Someone who opens `http://` ends up at `https://` |
| Make browsers remember HTTPS (HSTS) | Turn this on when HTTPS has worked well for a while. Browsers refuse plain HTTP for a year, and you cannot take that back quickly |
| Oldest TLS version | TLS 1.2 also works for older phones and programs. TLS 1.3 only for recent ones |

## Detection

### Sensitivity

Every rule that matches adds points, usually 5. A request with enough points is an attack.

| Setting | Meaning |
|---|---|
| Points needed to block | Lower is stricter and stops more real visitors by mistake. Higher lets more attacks through. 5 suits most applications |
| Let requests through when inspection fails | Not recommended. An attack that makes the inspection fail would get through too |

### Exceptions for some pages

Be stricter or softer for a part of your application. The first line that fits a request counts. `Move up` changes the order, `Edit` changes a line, and `Remove` takes it away.

Choose `+ Page`:

| Field | Meaning |
|---|---|
| Path | Starts with `/`. End with `*` for everything below it, such as `/admin/*` |
| Request methods | None chosen applies to every method |
| Mode | `Same as application`, Protect, Detect, or Off |
| Only for some rules | Another mode for a single rule. Often better than changing the whole page |

Example: editors write HTML below `/admin/articles/`, and that looks like cross-site scripting. Type `/admin/articles/*`, keep `Same as application`, and under `Only for some rules` set Cross-site scripting to Detect. Choose `Keep`, then `Review changes`.

### Largest requests

What is larger than this cannot be inspected completely, so Protect refuses it. Raise a number if real visitors run into it.

| Setting | Meaning |
|---|---|
| Whole request | Files included. Raise it for large uploads |
| Request without files | Forms, JSON, and other text |
| Web address (URL) | Path and query together |
| All headers together | Size of the headers |
| Start of an answer | Only used by rules that inspect answers |
| Number of headers | Most headers in one request |
| Number of form fields and parameters | Most fields in one request |
| Levels in JSON and XML | How deep values may be nested |
| Inspection time in milliseconds | Longest time to inspect one request |

Example: customers upload photos of up to 20 MB. Set `Whole request` to 25 MB.

## Block page

What a visitor sees when a request is refused. Sometimes that is a real visitor, so tell them how to reach you.

| Setting | Meaning |
|---|---|
| Title | The heading, such as `Access denied` |
| Message | The text below it. Your own text also replaces the tips under `What you can do`, so say what a visitor can do |
| Contact | An email address, a link, or other text. Visitors can send the block ID there, and you look it up under Activity. An email address or link also becomes a button, and the email already has the ID in its subject |
| Logo | PNG, JPEG, WebP, or SVG, up to 32 KB. `Remove logo` takes it away |
| HTTP status | 403 is usual. 404 hides that the page exists. Requests that are only too large have their own status |
| Use custom HTML | Replaces the whole page with your own. `{{id}}` is required and becomes the block ID. You can also use `{{title}}`, `{{message}}`, `{{logo}}`, and `{{contact}}` |
| Use custom JSON | For apps and scripts that ask for JSON. `{{id}}` is required |

`Preview` shows the page while you type, also as it looks on a phone. Scripts and images from other sites do not run in the preview, so it lacks the time, the website, and the buttons to copy the ID and go back. The block ID is always shown, and the rule that matched is never named.

---

Previous: [Getting started with the web panel](getting-started.md) · Next: [Rules in the web panel](rules.md)
