# DNS in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI](README.md)

Manage the records of your domains at your DNS provider. Press `6` for DNS. The [web panel](../web/dns.md) explains what everything is for, and the [CLI](../cli/dns.md) does the same with commands. Only an admin can use this page.

## Connect a provider

1. Press `n`, and choose the company whose name servers your domains use. The [web panel tutorial](../web/dns.md#connect-a-provider) has a table with what each of them needs.
2. Follow the steps on the screen, and enter what the form asks for.
3. Press `a`. Compare the addresses that the internet sees with those at your hosting provider, and press Enter. New records lead there.

| Key | What it does |
|---|---|
| `Enter` | Opens the records of the selected domain |
| `s` | DNSSEC and CNAME flattening of the domain, where the provider has them |
| `n` | Connects a provider, or replaces its credentials |
| `t` | Tests the connection |
| `x` | Forgets the provider. Its records stay |
| `a` | Changes the addresses of this server |
| `c` | Trusts [new addresses of Cloudflare](../web/dns.md#when-cloudflare-gets-new-addresses) |

## Manage records

| Key | What it does |
|---|---|
| `n` | Adds a record |
| `e` or `Enter` | Changes it |
| `p` | Turns the proxy on or off. Only with Cloudflare |
| `d` | Removes it |
| `/` | Searches |
| `[` `]` | Previous and next page |
| `i`, `w` | Imports or exports a zone file (BIND) |

Every change is shown first, with warnings.

## DNS records of an application

The step Protection of [the wizard](applications.md#add-an-application) shows where the domains lead, and makes missing records after the application is added. Later, open the application and press `n` on Overview. For the domain of the panel, press `n` on the tab Remote access.

| Key | What it does |
|---|---|
| `Enter` | Makes the records |
| `x` | Also replaces records that lead somewhere else |
| `p` | Through the proxy of the provider, or DNS only. Only with Cloudflare |
| `v` | For the panel: only in the VPN, or public |
| `r` | Tries again |

After you delete an application, the TUI offers to remove the records that Rakitra WAF made for it.

---

Previous: [Notifications, metrics, and syslog in the TUI](notifications-metrics-and-syslog.md) · Next: [Data and privacy in the TUI](data-and-privacy.md)
