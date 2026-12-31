# Applications in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

An application is one website or API behind Rakitra WAF. The commands start with `rakitra-waf app`. The same topic for the [TUI](../tui/applications.md) and the [web panel](../web/applications.md).

## From nothing to protected

Your shop runs on this server at port 3000, and visitors know it as `shop.example.com`.

1. Check that Rakitra WAF can reach it:

   ```sh
   rakitra-waf app probe 127.0.0.1:3000
   ```

2. Add it. It starts in detect mode, so nothing is blocked yet:

   ```sh
   rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 --profile general
   ```

3. Test the whole way, with a harmless sample attack:

   ```sh
   rakitra-waf app check shop
   ```

4. Point the DNS record of `shop.example.com` at this server, and turn on HTTPS:

   ```sh
   rakitra-waf app set shop --acme --accept-terms --email alex@example.com
   ```

5. Wait a week, [check what was recorded](events.md), then start to block:

   ```sh
   rakitra-waf app mode shop block
   ```

## app list

Shows all applications with their mode, domains, and traffic, whether each upstream answers, and until when a certificate is valid.

```
rakitra-waf app list [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf app list
blog  ◐ Detect  blog.example.com
  traffic      0.0 requests/s  0 blocked in 24 hours
  upstream     127.0.0.1:3000  ✓ healthy
shop  ◐ Detect  shop.example.com
  traffic      0.0 requests/s  0 blocked in 24 hours
  upstream     127.0.0.1:3000  ✓ healthy
```

`◐ Detect` means that attacks are recorded, `● Protect` that they are blocked, and `○ Off` that nothing is inspected. `✓ healthy` means that the upstream answers.

```console
$ rakitra-waf app list --json
[{"name":"blog","domains":["blog.example.com"],"mode":"detect","upstreams":[{"address":"127.0.0.1:3000","backup":false,"healthy":true,"active":0}],"requests_per_second":0.0,"blocked":0},{"name":"shop","domains":["shop.example.com"],"mode":"block","upstreams":[{"address":"127.0.0.1:3000","backup":false,"healthy":true,"active":0}],"requests_per_second":0.0,"blocked":19}]
```

## app show

Prints every setting of one application, also those that still have their default. The names on the left are the ones that [`app set`](#app-set) takes.

```
rakitra-waf app show [OPTIONS] <NAME>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |

```console
$ rakitra-waf app show shop
access.allow=[]
access.default=allow
access.deny=[]
access.deny_asns=[]
access.deny_countries=[]
access.only_countries=[]
balance=round_robin
block_page.contact=null
block_page.html=null
block_page.json=null
block_page.logo=null
block_page.message=null
block_page.status=403
block_page.title=null
client_ip.header=x-forwarded-for
client_ip.trusted_proxies=[]
domains=["shop.example.com"]
endpoints=[]
health_check=null
limits.body_bytes=8388608
limits.depth=32
limits.header_bytes=16384
limits.headers=100
limits.inspection_ms=250
limits.parameters=1000
limits.response_bytes=262144
limits.text_bytes=1048576
limits.url_bytes=32768
mode=detect
name=shop
on_engine_error=reject
threshold=5
timeouts.connect_seconds=5
timeouts.read_seconds=60
tls=null
upstream_http2=false
upstream_tls.ca=null
upstream_tls.server_name=null
upstream_tls.verify=true
upstreams=[{"address":"127.0.0.1:3000","backup":false,"weight":1}]
websocket=true
```

[Application settings](../../configuration/apps.md) explains each of them.

If the name does not exist:

```console
$ rakitra-waf app show nope
Failed: there is no application "nope"
```

## app probe

Connects to an address and reports whether an application answers there. Use it before `app add`, or when an upstream is down. It changes nothing.

```
rakitra-waf app probe [OPTIONS] <UPSTREAM>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<UPSTREAM>` | required | host:port, http://host, or https://host. |
| `--app <APP>` | not set | Use the upstream settings of this application, such as its own certificate authority. |

With `--app`, the test uses the upstream settings of that application, for example its own certificate authority.

```console
$ rakitra-waf app probe 127.0.0.1:3000
Answered in 21 ms with HTTP 200
✓ Connected
```

When nothing listens there, the exit code is 1:

```console
$ rakitra-waf app probe 127.0.0.1:3999
✕ 127.0.0.1:3999 refused the connection. Is the application running?
```

If the answer shows what the application is built with, the command suggests a [profile](#profiles). That is a guess from headers, cookies, and the start of the page.

## app add

Adds an application. Visitors can use it as soon as their DNS record points here.

```
rakitra-waf app add [OPTIONS] --domain <DOMAIN> --upstream <UPSTREAM> <NAME> [SETTINGS]...
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name for the new application, e.g. `shop`. You use it in every other command. |
| `[SETTINGS]...` | optional | Other settings as `name=value`, the same as in `app set` |
| `--domain <DOMAIN>` | required | Domain that visitors use, e.g. `shop.example.com`. May be repeated. |
| `--upstream <UPSTREAM>` | required | Where the application really runs: `host:port`, `http://host`, or `https://host`. May be repeated. |
| `--profile <PROFILE>` | not set | Add rules for what it is built with, starting in detect mode. Not listed? Use general: every application gets the same core protection. One of `wordpress`, `laravel`, `symfony`, `codeigniter`, `php`, `joomla`, `drupal`, `magento`, `nextjs`, `node`, `python`, `rails`, `spring`, `aspnet`, `api`, `general` |
| `--acme` | off | Automatic certificate from Let's Encrypt. |
| `--accept-terms` | off | Accept the Let's Encrypt terms of service. Needed once per server. |
| `--email <EMAIL>` | empty | Email for Let's Encrypt. |
| `--certificate <CERTIFICATE>` | not set | PEM file with the certificate and its intermediates, copied to the server. |
| `--key <KEY>` | not set | PEM file with its private key. |
| `--gate-password-file <FILE>` | not set | File containing the shared password for the access gate. |
| `--gate-secret-file <FILE>` | not set | File that holds the OIDC client secret. |
| `--captcha-secret-file <FILE>` | not set | File containing the CAPTCHA provider's secret key. |
| `--trusted-proxy <LIST>` | not set | IPs or networks of the [CDN or proxy in front](../../installation/cdn.md), separated by spaces, commas, or lines. May be repeated. |
| `--dns` | off | Also make the [DNS records](dns.md) at your provider. |
| `--proxied[=true\|false]` | `true` with Cloudflare | With `--dns`: whether visitors go through the proxy of the provider. |
| `--replace-dns` | off | With `--dns`: also replace records that lead somewhere else. |
| `--note <NOTE>` | empty | Note for the history. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |

First look at what would change:

```console
$ rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 --profile general --dry-run
--- active
+++ new
@@ -75,6 +75,13 @@
       field: "param:author"
       regex: "^\\d+$"
     apps: [blog]
+  - id: shop-secret-files
+    name: "Secret and backup files"
+    note: "Profile General site"
+    when:
+      field: path
+      regex: "(?i)/\\.(?:env|git|svn|hg|aws|ssh|htpasswd|DS_Store)(?:[./]|$)|\\.(?:sql|bak|old|swp)(?:\\.(?:gz|zip))?$"
+    apps: [shop]

 storage:
   path: /var/lib/rakitra-waf/rakitra-waf.db
@@ -83,3 +90,7 @@
   - name: blog
     domains: [blog.example.com]
     upstreams: ["127.0.0.1:3000"]
+
+  - name: shop
+    domains: [shop.example.com]
+    upstreams: ["127.0.0.1:3000"]
```

Then add it:

```console
$ rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 --profile general --yes --note "First application"
Applied as version 3.
```

More examples:

```sh
# Two domains and two servers
rakitra-waf app add shop --domain shop.example.com --domain www.shop.example.com \
  --upstream 10.0.0.11:3000 --upstream 10.0.0.12:3000

# With a certificate from Let's Encrypt
rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 \
  --acme --accept-terms --email alex@example.com

# With your own certificate
rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 \
  --certificate shop.pem --key shop.key

# With other settings from the start
rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 threshold=4 limits.depth=16
```

A name can only be used once, and so can a domain:

```console
$ rakitra-waf app add docs --domain shop.example.com --upstream 127.0.0.1:3000 --yes
Failed: invalid configuration:
- domain "shop.example.com" is used more than once
```

The options `--gate-password-file`, `--gate-secret-file`, and `--captcha-secret-file` belong to the [gate](bots-limits-and-gate.md#put-a-password-in-front) and the [challenge](bots-limits-and-gate.md#check-for-a-real-browser).

## Profiles

Every application gets the same core protection, whatever it is built with. A profile adds rules for files and pages that attackers look for in one kind of software. These rules start in detect mode.

| Your application | Profile | Extra rules |
|---|---|---|
| WordPress, WooCommerce | `wordpress` | XML-RPC, username lookup, PHP in the upload folder, `wp-config.php`, installer |
| Laravel, Filament, Livewire | `laravel` | Laravel logs, internal folders, Ignition and Telescope |
| Symfony | `symfony` | Profiler, internal folders |
| CodeIgniter | `codeigniter` | Internal folders, debug toolbar |
| PrestaShop, Moodle, Nextcloud, CakePHP, Yii, plain PHP | `php` | Composer files, `phpinfo`, Adminer, PHPUnit |
| Joomla | `joomla` | `configuration.php`, settings through the web API, installer, PHP in the image folder |
| Drupal | `drupal` | `settings.php`, private files, installer, PHP in the upload folder, code in form names |
| Magento, Adobe Commerce | `magento` | `env.php`, logs, setup pages, PHP in the media folder |
| Next.js | `nextjs` | Project files, `.next` folder, development server, skipping the middleware |
| React, Vue, Nuxt, Angular, Svelte, Astro, Express, NestJS | `node` | Project files, Vite development server |
| Django, Flask, FastAPI, Odoo | `python` | Source and SQLite files, debug toolbar, Werkzeug debugger |
| Ruby on Rails | `rails` | Keys, settings, logs, debug pages |
| Spring Boot | `spring` | Actuator, H2 console, Jolokia |
| ASP.NET | `aspnet` | `web.config`, internal folders, `elmah.axd`, `trace.axd` |
| Only an API: REST, GraphQL, gRPC | `api` | Debug and monitoring endpoints, unusual methods |
| Go, Rust, other Java, plain HTML, and everything else | `general` | None of its own |

Every profile also has a rule for secret and backup files, such as `/.env` and `/.git`.

If you are not sure, choose `general`. For a website with its own API, choose what the pages are built with. The profiles `spring` and `api` have a rule for Actuator that also matches the health checks of a monitoring service. Allow that service before you let the rule block.

Rakitra WAF can only protect what speaks HTTP. A database, mail server, SSH, or FTP cannot be an application.

## app set

Changes one or more settings. Write each as `name=value`, with the names from [`app show`](#app-show).

```
rakitra-waf app set [OPTIONS] <NAME> [SETTINGS]...
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |
| `[SETTINGS]...` | optional | One or more `name=value` pairs, with the names from `app show` |
| `--acme` | off | Automatic certificate from Let's Encrypt. |
| `--accept-terms` | off | Accept the Let's Encrypt terms of service. Needed once per server. |
| `--email <EMAIL>` | empty | Email for Let's Encrypt. |
| `--certificate <CERTIFICATE>` | not set | PEM file with the certificate and its intermediates, copied to the server. |
| `--key <KEY>` | not set | PEM file with its private key. |
| `--gate-password-file <FILE>` | not set | File containing the shared password for the access gate. |
| `--gate-secret-file <FILE>` | not set | File that holds the OIDC client secret. |
| `--captcha-secret-file <FILE>` | not set | File containing the CAPTCHA provider's secret key. |
| `--trusted-proxy <LIST>` | not set | IPs or networks of the [CDN or proxy in front](../../installation/cdn.md), separated by spaces, commas, or lines. May be repeated. |
| `--block-html <FILE>` | not set | Your own block page. Must contain {{id}}, and may contain {{title}}, {{message}}, {{logo}}, {{contact}}. |
| `--block-json <FILE>` | not set | Block response for clients that ask for JSON. Must contain {{id}}. |
| `--logo <FILE>` | not set | PNG, JPEG, WebP, or SVG for the block page, up to 32 KB. |
| `--note <NOTE>` | empty | Note for the history. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |

```console
$ rakitra-waf app set shop threshold=4 limits.depth=16 --dry-run
--- active
+++ new
@@ -94,3 +94,6 @@
   - name: shop
     domains: [shop.example.com]
     upstreams: ["127.0.0.1:3000"]
+    limits:
+      depth: 16
+    threshold: 4
```

Only the settings that you name change. How to write a value:

| Kind | Example |
|---|---|
| Number | `threshold=4` |
| Text | `balance=least_connections` |
| Yes or no | `websocket=false` |
| List | `domains='["shop.example.com","www.shop.example.com"]'` |
| List of objects | `upstreams='[{"address":"10.0.0.11:3000","weight":2},{"address":"10.0.0.12:3000"}]'` |
| Back to the default | `health_check=null` |

Put lists and objects between single quotes, or your shell changes them. A list replaces the old list, so write all entries.

Some values come from a file, because they are long or secret. They have their own options:

```sh
# Your own block page and logo
rakitra-waf app set shop --block-html block.html --logo logo.png

# The answer for programs that ask for JSON
rakitra-waf app set shop --block-json block.json

# Renew a certificate that you manage yourself
rakitra-waf app set shop --certificate shop.pem --key shop.key
```

`{{id}}` in the block page becomes the event ID. [Block page](../../configuration/apps.md#block-page) explains the other words.

A wrong name is refused, with a list of the names that exist:

```console
$ rakitra-waf app set shop treshold=5 --yes
Failed: application settings: unknown field `treshold`, expected one of `name`, `domains`, `upstreams`, `balance`, `upstream_http2`, `upstream_tls`, `health_check`, `timeouts`, `client_ip`, `websocket`, `tls`, `mode`, `threshold`, `on_engine_error`, `limits`, `access`, `endpoints`, `rate_limits`, `login_protection`, `challenge`, `behavior`, `waiting_room`, `anti_replay`, `gate`, `dynamic`, `api`, `block_page`
```

A change that weakens protection, such as a higher threshold, [asks for more than `--yes`](getting-started.md#how-a-change-is-confirmed).

## app mode

Switches an application between `detect`, `block`, and `off`.

```
rakitra-waf app mode [OPTIONS] <NAME> <MODE>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |
| `<MODE>` | required | The new mode. One of `block` (block attacks), `detect` (record only), `off` (no protection, temporarily) |
| `--reason <REASON>` | empty | Why protection is turned off. Needed for `off`, and written to the audit log. |
| `--for <DURATION>` | not set | How long protection stays off, e.g. 2h. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |

```console
$ rakitra-waf app mode shop block --dry-run
--- active
+++ new
-mode: detect
+mode: block
```

```console
$ rakitra-waf app mode shop block --yes
Applied as version 12.
```

Back to detect, when too many normal visitors are blocked:

```sh
rakitra-waf app mode shop detect
```

`off` stops the inspection for a limited time. It needs a reason and a duration, and the previous mode returns by itself:

```sh
rakitra-waf app mode shop off --reason "Testing a payment problem" --for 1h
```

Without them, the command is refused:

```console
$ rakitra-waf app mode shop off --yes
error: the following required arguments were not provided:
  --reason <REASON>
  --for <DURATION>

Usage: rakitra-waf app mode --yes --time-zone <TIME_ZONE> --reason <REASON> --for <DURATION> <NAME> <MODE>

For more information, try '--help'.
```

`detect` is almost always better than `off`, because it still shows you what happens.

## app check

Tests an application the way a visitor would use it. It looks up the domain in DNS, opens the application through the proxy, and sends one harmless sample attack.

```
rakitra-waf app check [OPTIONS] <NAME>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |

```console
$ rakitra-waf app check shop
✕ DNS shop.example.com: not found
✓ Visit: The application answered (HTTP 200) (39 ms)
✓ Attack: The sample attack was recognized and recorded, but passed on because of detect mode (25 ms) [RKT-C604-E9F5]
```

Here the domain has no DNS record yet, so the exit code is 1. The other two steps work before you change DNS. In block mode, the last line says that the sample attack was blocked. The attack is recorded as an event, which you can open with the ID at the end:

```sh
rakitra-waf events show RKT-C604-E9F5
```

## app locks

Shows who is locked out after too many failed sign-ins. This needs [login protection](bots-limits-and-gate.md#protect-a-login).

```
rakitra-waf app locks [OPTIONS] <NAME>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |

```console
$ rakitra-waf app locks shop
Nothing is locked out.
```

The columns are the number of the lock, the name of the login rule, the address, the account, and the time left. `-` means that the lock is not tied to one account.

## app unlock

Releases one lock before its time is over, for example for a colleague who forgot a password.

```
rakitra-waf app unlock [OPTIONS] <NAME> <ID>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |
| `<ID>` | required | Number of the lock, from `app locks` |

```console
$ rakitra-waf app unlock shop 6408500842433604016
The lock was released.
```

If it already ended, you see `Failed: that lock no longer exists`.

## app remove

Deletes an application, and the rules that are only for this application. Its visitors are refused from then on. The application itself keeps running, but nobody reaches it through Rakitra WAF.

```
rakitra-waf app remove [OPTIONS] <NAME>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | Name of the application. |
| `--dns` | off | Also remove its [DNS records](dns.md) that Rakitra WAF made. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |

Look first:

```console
$ rakitra-waf app remove blog --dry-run
--- active
+++ new
@@ -33,48 +33,6 @@
     # upload: { max_bytes: 5242880, allow_extensions: [jpg, png, pdf], deny_extensions: [svg] }
   # Bodies that break their own format. Record first, some clients really send these.
   - { id: body-001, name: Broken body, detector: malformed_body, mode: detect }
-  - id: blog-secret-files
-    name: "Secret and backup files"
-    note: "Profile WordPress"
-    when:
-      field: path
-      regex: "(?i)/\\.(?:env|git|svn|hg|aws|ssh|htpasswd|DS_Store)(?:[./]|$)|\\.(?:sql|bak|old|swp)(?:\\.(?:gz|zip))?$"
-    apps: [blog]
-  - id: blog-wp-config
-    name: "wp-config.php copies and debug logs"
-    note: "Profile WordPress"
-    when:
-      field: path
-      regex: "(?i)/wp-config[^/]*$|/wp-content/debug\\.log$"
-    apps: [blog]
-  - id: blog-wp-upload-php
-    name: "PHP run from the upload folder"
-    note: "Profile WordPress"
-    when:
...
```

```sh
rakitra-waf app remove blog
```

Old events of the application stay until their [retention](data-and-privacy.md) ends. To undo it, [go back to the version before](configuration-and-history.md#config-rollback).

---

Previous: [Getting started with the CLI](getting-started.md) · Next: [Rules in the CLI](rules.md)
