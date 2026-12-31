# DNS in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI](README.md)

Manage the records of your domains at your DNS provider, and let the domains of your applications lead to this server. The same topic for the [web panel](../web/dns.md) and the [TUI](../tui/dns.md).

These commands need the rights of an admin. Every command also has the [common options](getting-started.md#common-options), and each change [asks first](getting-started.md#how-a-change-is-confirmed). With `--yes`, a change that has warnings also needs `--accept-warnings`.

## Example: connect a provider

1. See the names of the [providers](../web/dns.md#connect-a-provider). With a name, you also get the steps to follow there and what it needs:

   ```sh
   rakitra-waf dns provider kinds
   rakitra-waf dns provider kinds route53
   ```

2. Save what you got in a file that only you can read, one `name=value` on each line. For AWS Route 53:

   ```
   access_key_id=AKIA…
   secret_access_key=…
   ```

   When a provider needs only a token, the file can have just the token.
3. Connect it. The credentials are tried first. Then delete your file:

   ```sh
   rakitra-waf dns provider set route53 --credentials-file aws.txt
   ```

4. See which addresses the internet sees, and use them for new records:

   ```sh
   rakitra-waf dns address
   rakitra-waf dns address 203.0.113.7
   ```

5. Add an application together with its records:

   ```sh
   rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 --dns
   ```

## dns link

Makes domains lead to this server. It shows where they lead now, and only adds what is missing.

```
rakitra-waf dns link [OPTIONS] <DOMAINS>...
```

| Option | Default | Meaning |
|---|---|---|
| `--proxied[=true\|false]` | `true` with Cloudflare | Whether visitors go through the proxy of the provider. Only Cloudflare has one |
| `--replace` | off | Also replace records that lead somewhere else |
| `--vpn` | off | To the [address of the panel in the VPN](../../installation/private-or-public.md#panel-only-in-the-vpn). Never through the proxy |

`--dry-run` only shows where they lead. If the domains go through the proxy, the application has to trust it. `app add --dns` does that by itself, and [`dns trust`](#dns-trust) does it for an application that is there already.

## dns unlink

Removes the records of domains that nothing here uses any more. Records that Rakitra WAF did not make stay.

```sh
rakitra-waf dns unlink shop.example.com
```

## dns trust

Lets applications trust the present addresses of Cloudflare, so that you see the real visitors. Without a name, it adds new addresses to all applications that trust some of them already.

```sh
rakitra-waf dns trust shop
rakitra-waf dns trust --panel
```

## dns status

Shows the providers, the addresses for new records, and who does not trust [new addresses of Cloudflare](#dns-trust) yet.

## dns address

Sets the public addresses of this server, IPv4 and IPv6. Without an address, it shows the ones that the internet sees.

## dns provider

| Command | What it does |
|---|---|
| `dns provider kinds [KIND]` | Lists the providers, or shows the steps for one |
| `dns provider set [NAME] --credentials-file <FILE>` | Connects a provider, or replaces its credentials. `-` reads them from stdin. The name is `cloudflare` unless you choose another. For a name of your own, add `--kind`, for example `--kind route53` |
| `dns provider test [NAME]` | Tries the credentials |
| `dns provider remove <NAME>` | Forgets the provider. Its records stay |

## dns zones

Lists the domains at the providers.

## dns records

Lists the records of a domain with their IDs. `--search`, `--type`, and `--proxied true|false` show only some.

```sh
rakitra-waf dns records example.com --type A
```

## dns add

```
rakitra-waf dns add [OPTIONS] <ZONE> <TYPE> <NAME> [VALUE]
```

`<NAME>` is for example `shop`, or `@` for the domain itself.

| Option | Default | Meaning |
|---|---|---|
| `--proxied[=true\|false]` | `false` | Through the proxy of the provider. Only for `A`, `AAAA`, and `CNAME` |
| `--ttl <SECONDS>` | the usual one of the provider | `1` is automatic, where the provider has that |
| `--priority <NUMBER>` | absent | For `MX` and `URI` |
| `--data <NAME=VALUE>` | absent | One part of the value, for types such as `SRV` and `CAA`. Can be used more than once |
| `--comment <TEXT>` | empty | Where the [provider has comments](../web/dns.md#what-each-provider-can-do) |
| `--ip <4\|6\|both>` | `both` | The proxy only answers with this kind of address |
| `--tag <NAME:VALUE>`, `--flatten` | absent | Only on paid plans of Cloudflare |

```sh
rakitra-waf dns add example.com MX @ mail.example.com --priority 10
rakitra-waf dns add example.com CAA @ --data flags=0 --data tag=issue --data value=letsencrypt.org
```

## dns set

Changes a record. It has the options of [`dns add`](#dns-add), and `--name` and `--value`. What you leave out stays.

```sh
rakitra-waf dns set example.com <ID> --value 203.0.113.8
```

## dns proxy

Turns the proxy on or off for some records. Only with Cloudflare.

```sh
rakitra-waf dns proxy example.com on <ID> <ID>
```

## dns remove

```sh
rakitra-waf dns remove example.com <ID>
```

## dns import

Adds the records of a zone file (BIND), at most 256 KB. `--proxied` sends visitors through the proxy where possible.

```sh
rakitra-waf dns import example.com zone.txt
```

## dns export

Saves all records as a zone file. `-` prints it.

```sh
rakitra-waf dns export example.com --output zone.txt
```

## dns dnssec

Shows DNSSEC, or turns it `on` or `off` with Cloudflare, Infomaniak, and OVHcloud. After turning it on, add the DS record that you see at the company where you bought the domain. Before turning it off, remove that record there and wait a day.

```sh
rakitra-waf dns dnssec example.com on
```

## dns flatten

Turns CNAME flattening for the whole domain `on` or `off`. Only on paid plans of Cloudflare.

---

Previous: [Notifications, metrics, and syslog in the CLI](notifications-metrics-and-syslog.md) · Next: [Data and privacy in the CLI](data-and-privacy.md)
