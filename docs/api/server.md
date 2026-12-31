# API: server

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

## Check that the server works

For a load balancer or a monitoring tool.

```
GET /api/v1/health
```

No sign-in is needed.

```sh
curl "$WAF/api/v1/health"
```

Example answer:

```json
{"status": "ok", "version": "1.0.0", "uptime_seconds": 500, "apps": 2}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `apps` | number | Number of applications that the caller may see. 0 without signing in. |
| `status` | text | `ok` while the service is running. |
| `uptime_seconds` | number | Seconds since the start. |
| `version` | text | Version of the program. |

`status` is `ok` when the server runs.

## Get the version

```
GET /api/v1/version
```

No sign-in is needed.

```sh
curl "$WAF/api/v1/version"
```

Example answer:

```json
{"name": "rakitra-waf", "version": "1.0.0"}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `name` | text | Name. |
| `version` | text | Version of the program. |

## See who can open the panel from other computers

```
GET /api/v1/remote-access
```

Permission: `config:read`. The answer is `null` when the panel is closed for other computers.

| Field of the answer | Type | Meaning |
|---|---|---|
| `listen` | text | IP address and port. |
| `urls` | list | Addresses to open in a browser. |
| `allow` | list | Who may connect. Everyone when it is empty. |
| `trusted_proxies` | list | Addresses of the CDN or proxy in front. |
| `client_ip_header` | text | Header in which it sends the address of the visitor. |
| `acme` | true or false | Whether the certificate comes from Let's Encrypt. |
| `own_certificate` | true or false | Whether the server made the certificate itself. Browsers warn about it. |
| `days_left` | number | Days until the certificate ends. |
| `fingerprint` | text | SHA-256 of the certificate. |
| `error` | text | What is wrong with the certificate, when something is. |
| `certificate`, `key` | text | Paths of the files on the server, when they are in the configuration. |
| `acme_error` | text | Why the last attempt with Let's Encrypt failed. |
| `acme_retry` | number | When it is tried again, in milliseconds since 1970. |
| `level` | text | `safe` when only private networks may connect, `warning` for chosen public addresses, `danger` for everyone. |

## Open or close the panel for other computers

Works at once at the address of the proxy, and after a restart with another `listen`. The same task in the [CLI](../tutorial/cli/getting-started.md#panel-open).

```
POST /api/v1/remote-access
```

Permission: `config:write`.

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"enabled": true, "listen": "", "names": ["waf.example.com"], "allow": ["203.0.113.7"], "acme": true, "consent": {"email": "", "accept_terms": true}, "dry_run": true}' \
  "$WAF/api/v1/remote-access"
```

| Field | Type | Meaning |
|---|---|---|
| `enabled` | true or false | `false` closes it, and the other settings do not matter. Required. |
| `listen` | text | IP address and port. Required. When it is empty, the first of `proxy.listen_tls`, or `0.0.0.0:9443` when there is none or a name is an IP address. |
| `names` | list | Domains or IP addresses that people use. Required. |
| `allow` | list | Who may connect. Everyone when it is empty. |
| `trusted_proxies` | list | Addresses of the CDN or proxy in front. When it is absent, they stay as they are. |
| `client_ip_header` | text | Header with the address of the visitor. When it is absent, it stays as it is. |
| `source` | text | Where the certificate comes from: `keep` (as it is now), `acme` (Let's Encrypt), `upload`, `files` or `own` (made by the server). |
| `upload` | object | `certificate` and `key` as PEM text, for the source `upload`. |
| `certificate`, `key` | text | Paths on the server, for the source `files`. |
| `acme` | true or false | Get a certificate from Let's Encrypt. Only counts without `source`. |
| `consent` | object | `email` and `accept_terms`. Needed once per server for `acme`. |
| `dry_run` | true or false | Only show what would change. |
| `accept_loosening` | true or false | Accept that more people can try to sign in. |

The answer is a [plan](configuration.md), like for every change of the configuration.

## See or change the panel in the VPN

The panel over HTTP, only at the address of the server in a VPN. Works at once. See [Panel only in the VPN](../installation/private-or-public.md#panel-only-in-the-vpn).

```
GET /api/v1/remote-access/vpn
POST /api/v1/remote-access/vpn
```

Permission: `config:read` to see it, `config:write` to change it.

```sh
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"enabled": true, "address": "10.8.0.1", "allow": ["10.8.0.2"], "dry_run": true}' \
  "$WAF/api/v1/remote-access/vpn"
```

| Field | Type | Meaning |
|---|---|---|
| `enabled` | true or false | `false` closes it. Required. |
| `address` | text | Address of the server in the VPN. |
| `allow` | list | Devices or networks of the VPN that may connect. At least one. |
| `dry_run` | true or false | Only show what would change. |
| `accept_loosening` | true or false | Accept that more people can try to sign in. |

The answer to a change is a [plan](configuration.md). `GET` answers with `open`, which is `null` when it is closed and otherwise has `address`, `url`, `allow` and `error`, and with `interfaces`: the private addresses of the server, each with `name`, `address`, `network` and `outgoing`. An address that is `outgoing` leads to the internet, and is refused.

## Run the security check

Looks for ways around the protection, such as an application that can be reached without the firewall. It changes nothing. See the [CLI](../tutorial/cli/security-check-and-cluster.md#doctor), the [TUI](../tutorial/tui/security-check-and-cluster.md), or the [web panel](../tutorial/web/security-check-and-cluster.md).

```
GET /api/v1/doctor
```

Permission: `doctor:read`.

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/doctor"
```

Example answer, shortened:

```json
[
  {
    "level": "medium",
    "app": "blog",
    "title": "No HTTPS",
    "evidence": "This application has no tls section",
    "impact": "Passwords and cookies can be read on the network, unless a proxy in front handles HTTPS.",
    "fix": "Add tls with acme: true, or your own certificate."
  },
  {
    "level": "medium",
    "app": "shop",
    "title": "Client IP headers can be forged",
    "evidence": "trusted_proxies 127.0.0.0/8 is very wide",
    "impact": "Anyone on that network can claim to be another IP and get past the IP lists.",
    "fix": "List only the addresses of the CDN or proxy actually in front of Rakitra WAF."
  },
  "..."
]
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `app` | text | Name of the application. |
| `evidence` | text | What was seen. |
| `fix` | text | How to fix it. Empty when it is fine. |
| `impact` | text | What could happen. Empty when it is fine. |
| `level` | text | `critical`, `medium`, `info` or `ok`. |
| `title` | text | Title. |

Errors: `401` without a valid token or session, `403` without the permission.

`level` is `critical`, `medium`, `info`, or `ok`. For `ok`, `impact` and `fix` are empty.

## Get the state of the cluster

`role` is `controller`, `node`, or `null` when this server is not part of a [cluster](../configuration/cluster.md).

```
GET /api/v1/cluster
```

Permission: `config:read`.

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/cluster"
```

Example answer:

```json
{
  "role": "controller",
  "revision": "9101d143e829d8ec",
  "controller": null,
  "synced": null,
  "problem": "",
  "nodes": [
    {
      "name": "node-1",
      "seen": 1798566600000,
      "current": true,
      "version": "1.0.0",
      "problem": ""
    }
  ]
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `controller` | text | On a node: where the configuration comes from, and when it last asked successfully. |
| `nodes` | list of objects | On the control plane. |
| `nodes[].current` | true or false | Whether it runs the newest configuration. |
| `nodes[].name` | text | Name. |
| `nodes[].problem` | text | What is wrong. Empty when all is well. |
| `nodes[].seen` | number | Absent when it did not connect since the control plane started. |
| `nodes[].version` | text | Version of the program. |
| `problem` | text | What is wrong. Empty when all is well. |
| `revision` | text | Of the configuration that is distributed, or that this node runs. |
| `role` | text | `controller` or `node`. Absent on a single server. |
| `synced` | number | When this node last got its configuration, in Unix milliseconds. |

Errors: `401` without a valid token or session, `403` without the permission.

---

Previous: [API: configuration](configuration.md) · Next: [API: DNS](dns.md)
