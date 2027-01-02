# Server settings

[Rakitra WAF documentation](../README.md) › [Configuration](README.md)

## proxy

Where visitors connect.

```yaml
proxy:
  listen: ["0.0.0.0:80"]
  listen_tls: ["0.0.0.0:443"]
```

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `[]` | Addresses for HTTP. Also needed for Let's Encrypt and for sending visitors on to HTTPS |
| `listen_tls` | `[]` | Addresses for HTTPS. Needed as soon as an application has `tls` |
| `https_port` | `443` | The port that visitors see for HTTPS. Change it only when it differs from `listen_tls`, for example behind Docker |
| `body_memory_mb` | `256` | Memory for all request bodies that are being inspected at the same time. When it is full, new requests with a body get status `503` |

`0.0.0.0` means all IPv4 addresses of the server. Use `"[::]:80"` for IPv6. On Linux, that normally accepts IPv4 too, so do not list both. A change here needs a restart.

## admin

How you manage the server.

```yaml
admin:
  socket: /run/rakitra-waf/admin.sock
  web_ui: true
  listen: 127.0.0.1:9180
```

| Setting | Default | Meaning |
|---|---|---|
| `socket` | `/run/rakitra-waf/admin.sock` | File that the CLI and TUI connect to on this server |
| `web_ui` | `true` | `false` turns the web panel off |
| `listen` | `127.0.0.1:9180` | Address of the web panel. Only addresses of the server itself are allowed |
| `remote` | absent | Access from other computers, see [Remote access](#remote-access) |
| `vpn` | absent | The panel without HTTPS inside of a VPN, see [In a VPN](#in-a-vpn) |

A change here needs a restart, except for `vpn`, and for `remote` at the address of the proxy.

### In a VPN

Opens the web panel by IP, at the port of `listen`, for example `http://10.8.0.1:9180`. The VPN encrypts the connection, so it needs no domain and no certificate.

```yaml
admin:
  vpn:
    address: 10.8.0.1
    allow: [10.8.0.2/32, 10.8.0.3/32]
```

| Setting | Default | Meaning |
|---|---|---|
| `vpn.address` | required | Address of this server in the VPN. Rakitra WAF listens on this one address only. Public addresses and `0.0.0.0` are refused |
| `vpn.allow` | required | Devices or networks of the VPN that may connect. Public networks are refused. Others get no answer |

While the VPN is off, the address is missing. Rakitra WAF then runs as usual, and tries again every few seconds. [`panel vpn open`](../tutorial/cli/getting-started.md#panel-vpn-open) writes this section for you. The CLI and TUI on other computers still need HTTPS.

### Remote access

Opens the panel, the CLI, and the TUI for other computers. It always uses HTTPS, and it is closed as long as the section is absent.

```yaml
admin:
  remote:
    listen: 0.0.0.0:443
    names: [waf.example.com]
    allow: [203.0.113.0/24]
```

| Setting | Default | Meaning |
|---|---|---|
| `remote.listen` | required | Address and port. When it is also in `proxy.listen_tls`, the proxy recognizes the panel by its domain, and no other port has to be open. Any other address is only for the panel |
| `remote.names` | required | Domains that you use to open it, without a port. Other names are refused. They must not belong to an application. An IP address only works with a `listen` of its own |
| `remote.allow` | `[]` | Addresses that may connect. Everyone when it is empty |
| `remote.client_ip.trusted_proxies` | `[]` | Addresses of a [CDN or proxy](../installation/cdn.md) in front of the panel. Only they may say who the visitor is |
| `remote.client_ip.header` | `x-forwarded-for` | Header in which they say it, as for [applications](apps.md#client-ip) |
| `remote.acme` | `false` | Get and renew a certificate from Let's Encrypt. Needs [`acme`](#acme), full domains in `names`, and port 80 |
| `remote.certificate` | absent | PEM file with a certificate and its intermediates |
| `remote.key` | absent | PEM file with the private key |

The command [`panel open`](../tutorial/cli/getting-started.md#panel-open) writes this section for you. To set it up by hand:

1. Add the section and put the address of your office or VPN in `allow`. Without it, everyone on the internet can try to sign in, and can delay your account by entering wrong passwords.
2. Reload: `sudo rakitra-waf reload`
3. Open `https://waf.example.com`.

With an address that is only for the panel, such as `0.0.0.0:9443`, restart instead (`sudo systemctl restart rakitra-waf`), open that port in the firewall of the server, and add it to the address: `https://waf.example.com:9443`. Then addresses that are not in `allow` get no answer at all. At the address of the proxy they see a short page with their own address. Behind a CDN, they see it at both.

Without `acme`, `certificate`, and `key`, the server makes its own certificate. The browser warns about it, because nobody has confirmed it. `sudo rakitra-waf doctor` on the server shows its fingerprint, so you can compare it with the one in the browser. To avoid the warning, set `acme: true`, or use a certificate that another tool renews. The server notices a renewed file by itself.

## logging

```yaml
logging:
  access: true
  mask: [national_id, tax_id]
```

| Setting | Default | Meaning |
|---|---|---|
| `access` | `true` | Write one line per request to the log |
| `mask` | `[]` | More names of fields whose values are hidden. Passwords, tokens, cookies, and similar names are always hidden |

Masked values are replaced before anything is written to the log or the database. A value inside a path, such as `/reset/TOKEN`, is not masked.

## storage

The database with events, recordings, exceptions, accounts, and history.

```yaml
storage:
  path: /var/lib/rakitra-waf/rakitra-waf.db
  max_mb: 1024
  event_days: 30
  audit_days: 365
  recording:
    sample_percent: 10
    days: 7
```

| Setting | Default | Meaning |
|---|---|---|
| `path` | `/var/lib/rakitra-waf/rakitra-waf.db` | File of the database. Certificates, secrets, and backups are in folders next to it |
| `postgres_file` | absent | File with the address of a PostgreSQL database, see [Cluster](cluster.md#postgresql) |
| `max_mb` | `1024` | Largest size, at least 10. When it is reached, the oldest recordings are deleted first, then the oldest events |
| `event_days` | `30` | How long events are kept |
| `audit_days` | `365` | How long the audit log is kept, at least 30 |
| `recording.enabled` | `true` | Whether requests are recorded for replay |
| `recording.sample_percent` | `10` | Share of normal requests that is recorded. Blocked and flagged requests are always recorded |
| `recording.days` | `7` | How long recordings are kept |
| `recording.body_bytes` | `65536` | A longer body is not recorded. At most 1 MiB (1048576) |

A higher `sample_percent` makes replay and readiness more certain and needs more disk space. On a site with few visitors, `100` is fine.

## live_traffic

Adds the page Live traffic to the web panel, which shows each request while it happens. Off until you turn it on. See [Live traffic](../tutorial/web/live-traffic.md).

```yaml
live_traffic:
  enabled: true
  sharing: true
  max_links: 1
```

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Whether the last requests are kept in memory and shown. Turning it off forgets them and stops all links |
| `sharing` | `false` | Whether an admin can make links for people without an account. Turning it off stops the links that exist. Needs `enabled` |
| `max_links` | `1` | Links that can exist at the same time, 1 to 50. Expired ones count too, until an admin withdraws them. A lower number does not stop links that exist |

Versions before this one refuse a file with `live_traffic`. Remove the section before you go back to one.

## acme

Certificates from Let's Encrypt or another issuer with the ACME protocol. An application uses it with [`tls.acme: true`](apps.md#https).

```yaml
acme:
  accept_terms: true
  email: admin@example.com
```

| Setting | Default | Meaning |
|---|---|---|
| `accept_terms` | `false` | Must be `true`. You accept the terms of the issuer |
| `email` | absent | The issuer can write to it about problems |
| `directory` | Let's Encrypt | Address of the issuer. For tests, use `https://acme-staging-v02.api.letsencrypt.org/directory`, whose certificates browsers do not trust |
| `ca` | absent | PEM file with the root certificate of a private issuer |
| `challenge` | `auto` | How the issuer checks the domain. `http`: over port 80. `dns`: with a record at your [DNS provider](#dns). `auto`: with DNS when a connected provider has all domains of the certificate, otherwise over port 80 |
| `storage` | `/var/lib/rakitra-waf/acme` | Folder for the account and certificates |

Over HTTP, port 80 must be open to the internet, or to your [CDN](../installation/cdn.md#certificates). With DNS, the server does not have to be reachable, so it also works for names that only lead into a VPN, and only this way gives certificates for `*.example.com`. The record `_acme-challenge` is removed again afterwards. Certificates are renewed when less than a third of their time is left. After a failure, it tries again after 5 minutes, then less often.

## dns

Lets Rakitra WAF manage records at a DNS provider. The [web panel](../tutorial/web/dns.md) or [`dns provider set`](../tutorial/cli/dns.md#dns-provider) write this section for you.

```yaml
dns:
  addresses: [203.0.113.7]
  providers:
    - name: cloudflare
      kind: cloudflare
      token_file: /etc/rakitra-waf/secrets/cloudflare
```

| Setting | Default | Meaning |
|---|---|---|
| `addresses` | `[]` | Public addresses of this server, IPv4 and IPv6. New records lead there. Private addresses are refused |
| `providers[].name` | required | A name of your choice |
| `providers[].kind` | required | `alibaba`, `azure`, `cloudflare`, `digitalocean`, `hetzner`, `infomaniak`, `ovhcloud`, `porkbun`, `route53`, `spaceship`, or `tencent` |
| `providers[].token_file` | required | File with the credentials. When the provider needs only a token, just the token. Otherwise a JSON object, for example `{"access_key_id": "…", "secret_access_key": "…"}`. `rakitra-waf dns provider kinds` lists the names, and [here is what they have to allow](../tutorial/web/dns.md#connect-a-provider) |
| `providers[].api` | the one of the provider | Only for a proxy of your own in front of the API |

In a [cluster](cluster.md), the credentials stay on the controller. Copy the file to a node when that node should get certificates through DNS. Without it, the node uses HTTP.

## geoip

Databases in MaxMind format (`.mmdb`), for rules and lists about countries and networks. They are not included because of their license.

```yaml
geoip:
  country: /etc/rakitra-waf/geoip/country.mmdb
  asn: /etc/rakitra-waf/geoip/asn.mmdb
```

| Setting | Default | Meaning |
|---|---|---|
| `country` | absent | Database of countries |
| `asn` | absent | Database of networks (ASN) |

`rakitra-waf access geoip` and the panel copy the file to the server and set this for you. Get a new database from time to time, because addresses move.

## backup

```yaml
backup:
  schedule: daily
  keep: 7
  passphrase_file: /var/lib/rakitra-waf/secrets/backup
```

| Setting | Default | Meaning |
|---|---|---|
| `schedule` | `off` | `off`, `daily`, or `weekly` |
| `keep` | `7` | How many automatic backups are kept, 1 to 1000. Backups that you make yourself are not deleted |
| `passphrase_file` | absent | File with the passphrase. Needed for a schedule |
| `directory` | `backups` next to the database | Folder for backups. Outside `/var/lib/rakitra-waf`, systemd needs an extra `ReadWritePaths` |

[Backup and restore](../tutorial/cli/backup-and-restore.md) shows how to use it.

## update

```yaml
update:
  url: https://releases.example.com/rakitra-waf
```

| Setting | Default | Meaning |
|---|---|---|
| `url` | absent | Folder on a web server with signed packages. It must start with `https://` |

The server only looks there when someone asks. It never installs a package without a valid signature.

---

Previous: [Configuration](README.md) · Next: [Application settings](apps.md)
