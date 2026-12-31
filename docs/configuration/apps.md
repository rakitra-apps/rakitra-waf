# Application settings

[Rakitra WAF documentation](../README.md) › [Configuration](README.md)

Each item under `apps` is one application. Only `name`, `domains`, and `upstreams` are needed.

```yaml
apps:
  - name: shop
    domains: [shop.example.com, www.shop.example.com]
    upstreams: ["127.0.0.1:3000"]
    mode: detect
    threshold: 5
```

The names below work in the file and in [`rakitra-waf app set`](../tutorial/cli/applications.md#app-set). To see the current values, run `rakitra-waf app show shop`.

## Basics

| Setting | Default | Meaning |
|---|---|---|
| `name` | required | Short name, used in commands and events |
| `domains` | required | Domains that visitors use. `*.example.com` covers every name with one more part, such as `a.example.com`, but not `example.com` or `a.b.example.com`. A full name in another application goes first |
| `upstreams` | required | Where the application runs, see [Upstreams](#upstreams) |
| `mode` | `detect` | `detect` only records, `block` refuses attacks, `off` inspects nothing |
| `threshold` | `5` | Score at which a request is blocked. Higher blocks less |
| `websocket` | `true` | Whether WebSocket connections are allowed |
| `on_engine_error` | `reject` | When the inspection fails: `reject` answers `503`, `pass` lets the request through |

## Upstreams

```yaml
    upstreams:
      - { address: "10.0.0.12:3000", weight: 5 }
      - { address: "10.0.0.13:3000" }
      - { address: "10.0.0.14:3000", backup: true }
    balance: least_connections
    health_check: { path: /health }
```

An upstream is an address such as `127.0.0.1:3000`, `http://app.internal`, or `https://app.internal`.

| Setting | Default | Meaning |
|---|---|---|
| `upstreams[].address` | required | `host:port`, `http://host`, or `https://host` |
| `upstreams[].weight` | `1` | An upstream with weight 5 gets five times as many requests as one with weight 1. From 1 to 1000 |
| `upstreams[].backup` | `false` | Only used while no other upstream works |
| `balance` | `round_robin` | `round_robin` takes turns, `least_connections` takes the one with the fewest open requests, `ip_hash` sends the same visitor to the same upstream |
| `health_check.path` | `/` | Page that is opened to see whether an upstream works |
| `health_check.interval_seconds` | `10` | Time between two checks |
| `health_check.timeout_seconds` | `2` | How long to wait for an answer |
| `health_check.failures` | `3` | After this many failures in a row, the upstream gets no requests. One good answer brings it back |
| `timeouts.connect_seconds` | `5` | How long to wait for a connection |
| `timeouts.read_seconds` | `60` | How long the upstream may be silent. Raise it for slow reports. It does not count for WebSocket |
| `upstream_http2` | `false` | Use HTTP/2 to the upstream. Needed for gRPC |
| `upstream_tls.verify` | `true` | Check the certificate of an `https://` upstream |
| `upstream_tls.server_name` | absent | Name in the certificate, when it differs from the address |
| `upstream_tls.ca` | absent | PEM file with the authority that signed the certificate |

Without `health_check`, an upstream is only skipped when a connection fails. When a connection fails, up to three upstreams are tried for a request.

## HTTPS

```yaml
    tls:
      acme: true
      redirect: true
```

| Setting | Default | Meaning |
|---|---|---|
| `tls.acme` | `false` | Get and renew a certificate automatically. Needs the section [`acme`](server.md#acme) |
| `tls.certificate` | absent | PEM file with your own certificate, followed by its intermediates |
| `tls.key` | absent | PEM file with its private key |
| `tls.min_version` | `"1.2"` | Oldest TLS version that is accepted, `"1.2"` or `"1.3"` |
| `tls.redirect` | `true` | Send visitors on HTTP to HTTPS, once there is a certificate |
| `tls.hsts` | `false` | Tell browsers to use only HTTPS for a year. Turn it on when HTTPS has been stable for a while |

Use either `acme`, or `certificate` and `key`. Certificates from files are read again at every reload, not when the file changes.

## Client IP

Set this when a CDN or another proxy stands in front of Rakitra WAF. Otherwise every visitor seems to have the address of that proxy, and deny lists and rate limits hit everyone at once.

```yaml
    client_ip: { trusted_proxies: ["10.0.0.0/8"], header: x-forwarded-for }
```

| Setting | Default | Meaning |
|---|---|---|
| `client_ip.trusted_proxies` | `[]` | Addresses of the proxy. Only they may say who the visitor is |
| `client_ip.header` | `x-forwarded-for` | Header with the address of the visitor. Some CDNs use their own, such as `cf-connecting-ip` |

The addresses and headers of common providers are in [Behind a CDN or proxy](../installation/cdn.md). How your application reads the address is in [What your application knows about a visitor](visitor-information.md).

List only addresses that belong to your proxy. Networks wider than `/8` for IPv4 or `/16` for IPv6 are refused, because a trusted address can claim to be any visitor.

## Limits

A request beyond a limit is not inspected, so block mode refuses it. Detect mode records it and lets it through.

```yaml
    limits: { body_bytes: 52428800 }
```

| Setting | Default | Meaning | Status when blocked |
|---|---|---|---|
| `limits.url_bytes` | `32768` | Length of path and query | 414 |
| `limits.headers` | `100` | Number of headers | 431 |
| `limits.header_bytes` | `16384` | Size of one header | 431 |
| `limits.parameters` | `1000` | Number of parameters | 400 |
| `limits.depth` | `32` | How deep JSON and XML may be nested, up to 128 | 400 |
| `limits.body_bytes` | `8388608` | Whole body with files, 8 MiB. Raise it for large uploads | 413 |
| `limits.text_bytes` | `1048576` | Body without files, 1 MiB | 413 |
| `limits.response_bytes` | `262144` | Start of a response that is inspected, 256 KiB. Only used with rules for responses | |
| `limits.inspection_ms` | `250` | Longest time for the inspection. After that, `on_engine_error` decides | 503 |

## Access

Deny and allow lists in the configuration file. The panel, TUI, and [`rakitra-waf access`](../tutorial/cli/ips-and-countries.md) keep their own lists in the database, and both count.

```yaml
    access:
      allow: [203.0.113.7]
      deny: [198.51.100.0/24]
      deny_countries: [XX]
```

| Setting | Default | Meaning |
|---|---|---|
| `access.default` | `allow` | `deny` refuses everyone who is not in `allow`, for example for an internal site |
| `access.allow` | `[]` | Addresses and networks that always get in. Rules still look at their requests |
| `access.deny` | `[]` | Addresses and networks that are refused |
| `access.only_countries` | `[]` | Only visitors from these countries get in. Two-letter codes |
| `access.deny_countries` | `[]` | Visitors from these countries are refused |
| `access.deny_asns` | `[]` | Visitors from these networks are refused, by number |

Countries need `geoip.country`, and networks need `geoip.asn`.

These lists only refuse visitors in `block` mode. In `detect` mode, the refusal is only recorded, and in `off` mode nothing happens. [Make an application private](../installation/private-or-public.md#make-an-application-private) shows all steps for an internal site.

## Endpoints

Another mode for some paths, or for some rules on those paths. The first one that fits counts.

```yaml
    endpoints:
      - path: /admin/articles/*
        methods: [POST]
        rules: { xss-001: detect }
      - path: /legacy/*
        mode: detect
```

| Setting | Default | Meaning |
|---|---|---|
| `endpoints[].path` | required | Exact path, or the start of one when it ends with `*` |
| `endpoints[].methods` | `[]` | Only these methods, in capital letters. All when empty |
| `endpoints[].mode` | absent | Mode for everything on this path |
| `endpoints[].rules` | `{}` | Mode for single rules on this path, by their ID |

For one mistake in one value, an [exception](../tutorial/cli/false-positives-and-exceptions.md) is safer than an endpoint, because it is narrower and ends.

## Rate limits

How many requests one visitor may send. When there are more, the visitor gets status `429` until the time is over.

```yaml
    rate_limits:
      - { name: general, requests: 300, seconds: 60, mode: detect }
      - { name: search, path: /search, requests: 20, seconds: 60, mode: block }
```

| Setting | Default | Meaning |
|---|---|---|
| `rate_limits[].name` | required | Name in events, such as `rate:general` |
| `rate_limits[].path` | `/*` | Path that counts |
| `rate_limits[].methods` | `[]` | Only these methods. All when empty |
| `rate_limits[].key` | `ip` | Who is counted: `ip`, or `header:NAME` for a header such as an API key |
| `rate_limits[].requests` | required | How many requests are allowed |
| `rate_limits[].seconds` | required | In how many seconds, 1 to 86400 |
| `rate_limits[].action` | `block` | `block` refuses, `challenge` asks the browser for a calculation |
| `rate_limits[].mode` | `detect` | `detect` only records who would be refused |

Visitors choose the value of a header themselves. When you count by header, also keep a limit by `ip`. Addresses on the allow list are not limited.

## Login protection

Locks out a visitor who fails to sign in too often. Rakitra WAF sees a failure by the status code of your application. When your application answers `200` to a wrong password, this does not work.

```yaml
    login_protection:
      - name: login
        path: /login
        username_field: email
        mode: block
```

| Setting | Default | Meaning |
|---|---|---|
| `login_protection[].name` | required | Name in events, such as `login:login` |
| `login_protection[].path` | required | Address that the sign-in form sends to |
| `login_protection[].methods` | `[POST]` | Methods that count |
| `login_protection[].failure_status` | `[401, 403]` | Status codes that mean "wrong password" |
| `login_protection[].username_field` | absent | Field with the account name, in a form or JSON. With it, failures are counted per address and account. Without it, per address |
| `login_protection[].attempts` | `5` | Failures before the lock, 1 to 100 |
| `login_protection[].seconds` | `600` | Time in which the failures are counted |
| `login_protection[].lock_seconds` | `900` | How long the lock lasts |
| `login_protection[].mode` | `detect` | `detect` only records who would be locked |

Add a rate limit on the same path too. It stops someone who tries one password on many accounts.

## Challenge

Asks the browser to do a small calculation before the visitor gets in. People notice a short wait. Simple bots cannot do it. Clients without JavaScript, such as scripts and mobile apps, fail too, so leave out paths that they use.

```yaml
    challenge: { mode: block, when: suspicious, difficulty: medium }
```

| Setting | Default | Meaning |
|---|---|---|
| `challenge.mode` | `detect` | `detect` only records who would be asked |
| `challenge.when` | `suspicious` | `suspicious` asks visitors that a rule, a rate limit, or their behavior points at. `always` asks everyone |
| `challenge.difficulty` | `medium` | `low`, `medium`, or `high`. Higher takes longer, also for real visitors |
| `challenge.path` | `/*` | Where it counts |
| `challenge.valid_seconds` | `3600` | How long a visitor who passed is not asked again, up to 30 days (2592000) |
| `challenge.captcha.provider` | `turnstile` | `turnstile`, `hcaptcha`, or `recaptcha` |
| `challenge.captcha.site_key` | required with a CAPTCHA | Public key from the provider |
| `challenge.captcha.secret_file` | absent | File with the secret key |
| `challenge.captcha.verify_url` | address of the provider | Other address to check answers |

With a CAPTCHA, the browsers of your visitors contact that company. The calculation stays as a way in when the company cannot be reached.

## Behavior

Notices visitors who cause many errors. A scanner that looks for hidden pages gets many `404` answers.

```yaml
    behavior: { mode: block, not_found: 30, errors: 50 }
```

| Setting | Default | Meaning |
|---|---|---|
| `behavior.mode` | `detect` | `detect` only records |
| `behavior.not_found` | `30` | How many `404` answers are allowed in `seconds`. `0` does not count them |
| `behavior.errors` | `50` | How many other answers from 400 up are allowed. `0` does not count them |
| `behavior.seconds` | `60` | Time in which they are counted |
| `behavior.block_seconds` | `600` | How long the visitor is held back after that |
| `behavior.action` | `block` | `block`, or `challenge` |

## Waiting room

Lets only a limited number of visitors in at the same time. The others see a page and get in when a place is free. Use it for a sale or ticket office that would otherwise overload your application.

```yaml
    waiting_room: { max_visitors: 500, session_seconds: 600 }
```

| Setting | Default | Meaning |
|---|---|---|
| `waiting_room.max_visitors` | `500` | How many visitors at the same time, 1 to 100000 |
| `waiting_room.session_seconds` | `600` | A visitor who sends nothing for this long loses their place |

It only works while the application is in block mode. The queue is in memory and starts again after a restart.

## Anti-replay

Each request to a path needs a token that works once. The token comes with the answer before, as a cookie. This stops someone who sends the same payment form twice, or copies a request.

```yaml
    anti_replay: { mode: detect, path: /pay }
```

| Setting | Default | Meaning |
|---|---|---|
| `anti_replay.mode` | `detect` | `detect` only records requests without a valid token |
| `anti_replay.path` | `/*` | Where a token is needed |
| `anti_replay.methods` | `[POST]` | Methods that need one |
| `anti_replay.valid_seconds` | `300` | How long a token is valid |

## Gate

A sign-in page in front of the application, for example for a test site or an admin area that has no good sign-in of its own.

With one shared password:

```sh
rakitra-waf app set shop gate.kind=password gate.path='/admin/*' --gate-password-file password.txt
```

With the accounts of your company through OpenID Connect (OIDC):

```yaml
    gate:
      kind: oidc
      issuer: https://id.example.com
      client_id: shop
      secret_file: /etc/rakitra-waf/secrets/oidc
      email_domains: [example.com]
```

With an LDAP directory:

```yaml
    gate:
      kind: ldap
      ldap_url: ldaps://ldap.example.com
      bind_dn: "uid={username},ou=people,dc=example,dc=com"
```

| Setting | Default | Meaning |
|---|---|---|
| `gate.kind` | `password` | `password`, `oidc`, or `ldap` |
| `gate.path` | `/*` | What is behind the sign-in page |
| `gate.session_seconds` | `28800` | How long a sign-in lasts, 8 hours |
| `gate.password_hash` | absent | Argon2 hash of the shared password. The interfaces make it for you |
| `gate.issuer` | absent | OIDC: address of the provider |
| `gate.client_id` | absent | OIDC: name of your application at the provider |
| `gate.secret_file` | absent | OIDC: file with the client secret |
| `gate.emails` | `[]` | OIDC: only these people |
| `gate.email_domains` | `[]` | OIDC: only email addresses of these domains. When both lists are empty, everyone the provider knows gets in |
| `gate.ldap_url` | absent | LDAP: `ldaps://host`. `ldap://` is only allowed for a server on the same computer |
| `gate.bind_dn` | absent | LDAP: name to sign in with. `{username}` is replaced by what the visitor types |

Addresses on the allow list also have to sign in here.

## Dynamic

Sends pages in a different form at each visit. This makes it harder for tools to read them automatically.

```yaml
    dynamic: { path: "/*", html: true, js: false }
```

| Setting | Default | Meaning |
|---|---|---|
| `dynamic.path` | `/*` | Which pages |
| `dynamic.html` | `true` | Change HTML pages |
| `dynamic.js` | `false` | Change scripts, except modules. Test your site well before you turn this on |

Search engines may read such pages less well. Do not use it for pages that people should find.

## Block page

What a visitor sees when a request is refused. The ID is always shown.

```yaml
    block_page:
      title: Request blocked
      message: Contact us if this is a mistake.
      contact: support@example.com
```

| Setting | Default | Meaning |
|---|---|---|
| `block_page.status` | `403` | 400, 403, 404, 406, 410, or 429. Requests over a limit keep their own status |
| `block_page.title` | `Access denied` | Up to 100 characters |
| `block_page.message` | a standard text with tips | Up to 1,000 characters. Your own message also replaces the tips |
| `block_page.contact` | absent | Email address, phone number, or web address, up to 200 characters. An email address or web address also becomes a button |
| `block_page.logo` | absent | PNG, JPEG, WebP, or SVG on the server, up to 32 KB |
| `block_page.html` | absent | Your own page, up to 32 KB |
| `block_page.json` | absent | Answer for clients that ask for JSON, up to 4 KB |

`html` and `json` must contain `{{id}}`. They may also use `{{title}}`, `{{message}}`, `{{logo}}`, and `{{contact}}`:

```yaml
      html: "<h1>Sorry</h1><p>Tell us this ID: {{id}}</p>"
      json: '{"error": "request_rejected", "id": "{{id}}"}'
```

Rule names cannot be shown on the page, because they would help an attacker.

## API protection

For applications that are an API.

```yaml
    api:
      graphql: { path: /graphql, max_depth: 10, mode: detect }
      grpc: { descriptor: /etc/rakitra-waf/service.protoset, mode: detect }
      websocket: { max_message_bytes: 65536 }
      schema: { learn: true, mode: detect }
```

| Setting | Default | Meaning |
|---|---|---|
| `api.graphql.path` | `/graphql` | Address of the GraphQL API |
| `api.graphql.max_depth` | `10` | How deep a query may be nested |
| `api.graphql.max_complexity` | `1000` | How many fields a query may ask for. A field in a list counts as often as `first`, `last`, or `limit` says |
| `api.graphql.max_batch` | `10` | How many operations one request may have |
| `api.graphql.introspection` | `true` | Whether clients may ask for the schema. Turn it off for a private API |
| `api.graphql.mode` | `detect` | Events have the rule ID `graphql` |
| `api.grpc.descriptor` | absent | File that describes your services. Make it with `protoc --include_imports --descriptor_set_out=service.protoset service.proto` |
| `api.grpc.mode` | `detect` | Events have the rule ID `grpc`. Methods that are not in the file match |
| `api.websocket.max_message_bytes` | `65536` | Longest message. With this section, messages of clients are inspected too |
| `api.schema.learn` | `false` | Learn which addresses and fields are used. Only names and types are remembered, not values |
| `api.schema.file` | absent | OpenAPI 3 document that requests are compared with |
| `api.schema.mode` | `detect` | Events have the rule ID `openapi` |

[API protection in the CLI tutorial](../tutorial/cli/api-protection.md) shows how to go from learning to blocking.

---

Previous: [Server settings](server.md) · Next: [What your application knows about a visitor](visitor-information.md)
