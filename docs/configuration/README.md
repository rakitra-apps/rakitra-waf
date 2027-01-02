# Configuration

[Rakitra WAF documentation](../README.md)

All settings are in one YAML file. You can change them in the web panel, the TUI, or the CLI, which write to this file for you, or edit the file yourself.

## Where the file is

| Installed as | File |
|---|---|
| Linux package or offline package | `/etc/rakitra-waf/rakitra-waf.yaml` |
| Docker | `deploy/docker/rakitra-waf.yaml` on the computer |
| Kubernetes | `config` in the Helm values |
| From source | The file you name with `run --config` |

An example with every setting and a comment for each is in [examples/rakitra-waf.yaml](../../examples/rakitra-waf.yaml). On an installed server it is `/usr/share/doc/rakitra-waf/example.yaml`.

## The sections

| Section | What it sets | Explained in |
|---|---|---|
| `version` | Version of the file format. Always `1` | This page |
| `proxy` | Addresses and ports for visitors | [Server](server.md#proxy) |
| `admin` | Socket, web panel, and remote access | [Server](server.md#admin) |
| `logging` | Access log and masked names | [Server](server.md#logging) |
| `storage` | Database, recordings, and how long data is kept | [Server](server.md#storage) |
| `acme` | Certificates from Let's Encrypt | [Server](server.md#acme) |
| `geoip` | Databases for countries and networks | [Server](server.md#geoip) |
| `backup` | Schedule and passphrase | [Server](server.md#backup) |
| `update` | Where updates come from | [Server](server.md#update) |
| `apps` | Your applications | [Applications](apps.md) |
| `rules` | Detectors and your own rules | [Rules](rules.md) |
| `rule_sets` | OWASP CRS and ModSecurity rules | [Rules](rules.md#rule-sets) |
| `feeds` | Threat feeds and virtual patches | [Rules](rules.md#feeds) |
| `metrics` | Endpoint for Prometheus | [Integrations](integrations.md#metrics) |
| `notifications` | Telegram, Discord, and webhook | [Integrations](integrations.md#notifications) |
| `live_traffic` | Requests in the web panel while they happen, and links to share them | [Server](server.md#live_traffic) |
| `syslog` | Events for a SIEM | [Integrations](integrations.md#syslog) |
| `advisor` | AI Advisor and AI chat | [Integrations](integrations.md#ai-advisor) |
| `cluster` | Several servers | [Cluster](cluster.md) |
| `shared_limits` | Rate limits counted together | [Cluster](cluster.md#shared-limits) |
| `kubernetes` | Ingress controller | [Cluster](cluster.md#kubernetes) |
| `plugins` | Your own checks in WebAssembly | [Plugins and eBPF](plugins-and-ebpf.md) |
| `ebpf` | TCP counters from the kernel | [Plugins and eBPF](plugins-and-ebpf.md#ebpf) |

Everything has a default, so a small file is enough:

```yaml
version: 1

proxy:
  listen: ["0.0.0.0:80"]

rules:
  - { id: sqli-001, name: SQL and NoSQL injection, detector: sql_injection, mode: block }
  - { id: xss-001, name: Cross-site scripting, detector: xss, mode: block }

apps:
  - name: shop
    domains: [shop.example.com]
    upstreams: ["127.0.0.1:3000"]
```

Without the list `rules`, no attack is recognized. The file from the packages has all built-in detectors.

## Edit the file

1. Open it: `sudo nano /etc/rakitra-waf/rakitra-waf.yaml`
2. Check it. This does not change anything:

   ```sh
   sudo rakitra-waf config check
   ```

3. Use it:

   ```sh
   sudo rakitra-waf reload
   ```

A reload keeps existing connections. When the new file has a mistake, the command says where, and the old settings stay active.

YAML uses spaces to show what belongs together. Always use spaces, never tabs. A name that does not exist is refused, so a typing mistake cannot go unnoticed.

### What needs a restart

Changes to `proxy.listen`, `proxy.listen_tls`, and everything in `admin` only take effect after `sudo systemctl restart rakitra-waf`. The reload command tells you when this is needed. Everything else works at once.

## Change the file without an editor

`app set` and `rule set` change single settings. The names are the same as in the file, with dots between the levels:

```sh
rakitra-waf app set shop threshold=7 limits.depth=16
```

Comments in the file stay. Every change shows the difference first and makes a new version in the [history](../tutorial/cli/configuration-and-history.md).

If you edited the file and have not reloaded yet, other changes are refused until you do. This way your edit is not lost.

## Durations, sizes, and lists

- The name of a setting says its unit: `lock_seconds`, `event_days`, `max_mb`, `body_bytes`. Write only the number.
- A list can be written as `[a, b]`, or with one item per line that starts with `-`.
- Put quotes around values with special characters, such as `"0.0.0.0:80"` or `"*"`.
- A path of an application, such as `/admin/*`, is exact unless it ends with `*`.

## Secrets

Passwords, tokens, and keys are not in the configuration file. The file only has the path of another file, for example `token_file: /etc/rakitra-waf/secrets/telegram`. That way they do not show up in the history or in a copy of the configuration.

When you use the panel, TUI, or CLI, the secret file is made for you in `/var/lib/rakitra-waf/secrets`. When you make one yourself, let only the service read it:

```sh
sudo install -d -m 700 -o rakitra-waf -g rakitra-waf /etc/rakitra-waf/secrets
sudo install -m 600 -o rakitra-waf -g rakitra-waf token.txt /etc/rakitra-waf/secrets/telegram
```

## What is not in the file

Exceptions, entries of the deny and allow lists that were added while the server runs, user accounts, and API tokens are in the database. A [backup](../tutorial/cli/backup-and-restore.md) has both the file and the database.

---

Previous: [Rule packages and feeds in the web panel](../tutorial/web/rule-packages-and-feeds.md) · Next: [Server settings](server.md)
