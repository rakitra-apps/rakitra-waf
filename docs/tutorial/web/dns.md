# DNS in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel](README.md)

With an account at a DNS provider, Rakitra WAF makes the DNS records of your applications itself, and you can manage every other record without another website. You find it in the menu under DNS Provider, with a page each for Records, Provider, and Addresses. The same topic for the [CLI](../cli/dns.md) and the [TUI](../tui/dns.md).

Only an admin can open these pages, because a wrong record can take a whole domain offline.

## Connect a provider

1. In the panel, open DNS Provider, Provider, and choose the company whose name servers your domains use.
2. The page lists the steps at that company, with a link to the right place. Give access only to the domains that this server needs.
3. Enter what the page asks for, and press `Test and continue`.
4. Open Addresses, and press `Find automatically`. Compare the result with the address at your hosting provider, and save. New records lead there.

| Provider | What you need | What it has to allow |
|---|---|---|
| Alibaba Cloud DNS | AccessKey ID and secret of a RAM user | `AliyunDNSFullAccess` |
| AWS Route 53 | Access key ID and secret access key of an IAM user | `route53:ListHostedZones`, `GetHostedZone`, `ListResourceRecordSets`, `ChangeResourceRecordSets` |
| Azure DNS | Subscription ID, tenant ID, client ID, and client secret of an application | The role DNS Zone Contributor for the DNS zone |
| Cloudflare | API token | The template "Edit zone DNS" |
| DigitalOcean DNS | Personal access token | `create`, `read`, `update`, and `delete` for `domain` |
| Hetzner DNS | API token of the project with the zones, from the Hetzner Console | Read & Write |
| Infomaniak | API token | `domain:read`, `dns:read`, `dns:write`, and `domain:write` for DNSSEC |
| OVHcloud | Region, application key, application secret, and consumer key | `GET`, `POST`, `PUT`, and `DELETE` for `/domain/zone*` |
| Porkbun | API key and secret API key | API Access turned on for each domain |
| Spaceship | API key and API secret | Reading domains, reading and writing DNS records |
| Tencent Cloud DNS (DNSPod) | SecretId and SecretKey of a user | `QcloudDNSPodFullAccess` |

What you enter is tried before it is saved, and is never shown again. On the page Provider, `Test connection` tries it once more, `Replace the credentials` takes new ones, and `Connect another account` adds a second account, also at another company. `Remove` forgets an account, and leaves its records as they are.

Your provider is not in the list? Everything else works with any provider. Make the records there by hand.

## What each provider can do

The forms use the words of the provider, and only show what it can do:

| | Where |
|---|---|
| A proxy that hides the address of your server | Cloudflare |
| Turning DNSSEC on and off | Cloudflare, Infomaniak, OVHcloud. For others, do it on their website |
| Comments on records | Alibaba Cloud, Azure, Cloudflare, Hetzner, Porkbun, Tencent Cloud |
| One TTL for all records of the same name and type | AWS Route 53, Azure, Hetzner |

Some records are shown, but can only be changed at the provider. Examples are aliases and routing policies of AWS, and records that are turned off or protected.

## DNS records of an application

When you [add an application](applications.md#add-an-application), the wizard shows where each domain leads now:

| What you see | What happens |
|---|---|
| Has no DNS record yet | The record is made after the application is added. Clear `Make the missing records at my DNS provider` if you do not want that |
| Leads to this server already | Nothing |
| Leads somewhere else now | You see the present record. It stays, unless you choose to replace it |
| Make these records where you manage this domain | No connected provider has the domain. Copy the records to the one that does |
| Cannot be determined | The domain goes through a CDN, which hides where it leads |

With Cloudflare, new records go through its proxy, which hides the address of your server, unless you choose `Straight to this server`. With the proxy, the application trusts the addresses of Cloudflare, so you still see the real visitors. With other providers, visitors come straight to your server.

When something goes wrong at the provider, the application is there all the same. Open it, press `DNS`, and try again there. That button is also for later.

When you add a domain to an application that is there already, the page Connection shows the same, and the records are made after you save.

When you delete an application, you can remove its records too. Only those that Rakitra WAF made are offered. It knows them by their comment. For a provider without comments, it names the records instead, and you remove them yourself.

## A domain for the panel

Under Server, Remote access, `DNS` makes the record for the domain of the panel. With `Only in the VPN`, the domain leads to the address of the panel in the VPN. This and a certificate through DNS make a panel that [opens in the VPN by name](../../installation/private-or-public.md#a-name-and-a-certificate-without-a-warning).

## Manage records

Open Records, and choose a domain. You can search, and choose a type. With Cloudflare, you can also choose whether they go through the proxy.

| Button | What it does |
|---|---|
| `Add a record` | Every type that the provider has. The form shows what the type needs |
| The pencil and the bin | Change or remove one record |
| `Turn the proxy on`, `Turn the proxy off`, `Remove selected` | All that you ticked. The proxy is only there with Cloudflare |
| `Import`, `Export` | A zone file (BIND), for example from your old provider |
| `Domain settings` | Name servers, DNSSEC, and with Cloudflare CNAME flattening |

Every change is shown first. Read the warnings, for example about email or about the panel itself. When someone changed the record at the provider in the meantime, nothing happens and you see the new one first.

> [!NOTE]
> Going back to an older version of the settings does not bring back DNS records. The [audit log](users-tokens-and-audit.md#audit-log) has the old values.

## When Cloudflare gets new addresses

Rakitra WAF looks once a day whether Cloudflare has addresses that your applications do not trust yet. Visitors who come through them would all seem to have the same address. You get a [notification](notifications-metrics-and-syslog.md), and `Trust these addresses` on the page Provider adds them.

---

Previous: [Notifications, metrics, and syslog in the web panel](notifications-metrics-and-syslog.md) · Next: [Data and privacy in the web panel](data-and-privacy.md)
