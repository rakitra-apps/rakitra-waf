# Behind a CDN or proxy

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

A service such as Cloudflare can stand between your visitors and your server. DNS then shows its addresses, not the one of your server. This works for your applications and for the web panel, with every provider that passes on normal HTTPS requests.

Does your provider only answer DNS questions, or is its record set to "DNS only"? Then visitors connect straight to the server, and you do not need this page.

## What has to be right

1. **Rakitra WAF knows the addresses of the CDN.** Otherwise every visitor seems to have the address of the CDN. Limits and lists then hit everyone at once, and `--allow` refuses you at the panel.
2. **The CDN uses HTTPS to your server.** Without it, the way from the CDN to you can be read, and the panel refuses to open.
3. **The CDN keeps the domain.** The `Host` header and the name in the TLS handshake must be the domain that the visitor typed. Cloudflare does this by itself. Others have a setting such as "Forward host header".
4. **The CDN does not cache the panel.** Rakitra WAF marks its data with `no-store`, so do not add a rule that caches everything.

## Cloudflare

The easiest way is to [connect your account](../tutorial/web/dns.md#connect-a-provider). Rakitra WAF then makes the records, trusts the addresses of Cloudflare, and tells you when there are new ones. You still have to choose the encryption mode below. Without an account in Rakitra WAF, do it by hand.

Get the [current list of addresses](https://www.cloudflare.com/ips/) and give it to your application and to the panel:

```sh
V4="$(curl -fsSL https://www.cloudflare.com/ips-v4)"
V6="$(curl -fsSL https://www.cloudflare.com/ips-v6)"
sudo rakitra-waf app set shop --trusted-proxy "$V4" --trusted-proxy "$V6" client_ip.header=cf-connecting-ip
sudo rakitra-waf panel open waf.example.com --accept-terms --allow 203.0.113.7 \
  --trusted-proxy "$V4" --trusted-proxy "$V6" --client-ip-header cf-connecting-ip
```

Replace `203.0.113.7` with the address that you visit from. `--accept-terms` accepts the [terms of Let's Encrypt](https://letsencrypt.org/repository/). Is the panel open already? Then leave out both, and they stay as they are.

Then, in the dashboard of Cloudflare:

1. Under DNS, set the records to "Proxied".
2. Under SSL/TLS, choose the encryption mode **Full (strict)**. "Flexible" does not work: it connects without HTTPS, and visitors are sent in circles.

The panel has to stay on port 443. Cloudflare does not pass on port 9443.

## Other providers

You need two things from the documentation of your provider: the list of addresses that connect to your server, and the header with the address of the visitor. These were checked on December 31, 2026:

| Provider | Addresses | Header |
|---|---|---|
| Cloudflare | [IPv4](https://www.cloudflare.com/ips-v4), [IPv6](https://www.cloudflare.com/ips-v6) | `cf-connecting-ip` |
| bunny.net | [IPv4](https://bunnycdn.com/api/system/edgeserverlist/plain), [IPv6](https://bunnycdn.com/api/system/edgeserverlist/IPv6) as JSON | `x-real-ip` |
| Fastly | [JSON](https://api.fastly.com/public-ip-list) | `x-forwarded-for` |
| Amazon CloudFront | [JSON](https://ip-ranges.amazonaws.com/ip-ranges.json), the entries with `CLOUDFRONT_ORIGIN_FACING` | `x-forwarded-for` |
| Your own proxy or load balancer | Its IP address | `x-forwarded-for` |

`--trusted-proxy` takes a single address, a network, or a whole list with spaces, commas, or lines between the entries. For a list in JSON, take out the addresses first, for example with `jq`:

```sh
LIST="$(curl -fsSL https://api.fastly.com/public-ip-list | jq -r '.addresses[], .ipv6_addresses[]')"
sudo rakitra-waf app set shop --trusted-proxy "$LIST"
```

`x-forwarded-for` is the default. When your provider has a header of its own that it always overwrites, use that one. Only list addresses of your provider: whoever has a trusted address can claim to be any visitor.

Providers add addresses from time to time. Run the commands again when they do. The new list replaces the old one. Until then, visitors who come through a new address seem to have the address of the CDN, and `--allow` refuses them at the panel.

## Certificates

Let's Encrypt works behind a CDN, also while the record is proxied. The check of the domain may arrive over HTTP or HTTPS.

If the certificate does not come, the CDN is probably stopping the check. Look for these:

| In the CDN | What to do |
|---|---|
| It sends all visitors to HTTPS, and checks the certificate of your server strictly | Let it accept any certificate until the first one is there. In Cloudflare, choose "Full", and "Full (strict)" afterwards |
| A challenge, a login, or a country rule stops the request | Let the path `/.well-known/acme-challenge/` through |
| A `CAA` record in DNS names other issuers | Add `letsencrypt.org` |

You can also use a certificate that your CDN makes for the way to your server, such as an origin certificate of Cloudflare. Browsers do not trust it, so it only works while the CDN is in front. For an application, use [`--certificate` and `--key`](first-setup.md#your-own-certificate). For the panel, too:

```sh
sudo rakitra-waf panel open waf.example.com --certificate origin.pem --key origin.key
```

## Keep the address of the server hidden

A CDN only hides the address in DNS. It can still be known from before, or be found in other ways.

- Let only the addresses of the CDN connect to ports 80 and 443, in the firewall of the server or of your hosting provider. This matters most: without it, whoever knows the address can go around the CDN. Requests still pass through Rakitra WAF.
- Look for other DNS records with the same address, such as for mail or `ftp`.
- Old addresses stay in public archives of DNS. If yours was public before, ask your hosting provider for a new one.

Keep the port for SSH open for yourself, so that you do not lock yourself out.

## Without a CDN again

```sh
sudo rakitra-waf app set shop client_ip.trusted_proxies=[] client_ip.header=x-forwarded-for
sudo rakitra-waf panel open waf.example.com --direct
```

## When it does not work

| What you see | Cause | What to do |
|---|---|---|
| `This request came through a CDN or proxy at ...` | The panel does not know this address of the CDN, or looks in another header | Add the address with `--trusted-proxy`, and check `--client-ip-header` |
| `Your address ... may not open this panel` | The CDN is known, and your own address is not allowed | Run `panel open` again with this address in `--allow` |
| `The CDN or proxy in front of this panel connects to the server without encryption` | The CDN uses HTTP to your server | Choose HTTPS, in Cloudflare "Full (strict)" |
| The browser says that there are too many redirects | The same, for an application | The same |
| Cloudflare shows error 525 | The application has no certificate for this domain | [Turn on HTTPS](first-setup.md#step-5-turn-on-https) |
| Cloudflare shows error 526 | The mode is "Full (strict)", and there is no valid certificate yet | `sudo rakitra-waf panel status` says why Let's Encrypt gave none, and when it is tried again. See [Certificates](#certificates) |
| Status 421 | The CDN sends another domain in `Host` or in the TLS handshake | Let it send the domain of the visitor |

---

Previous: [First setup](first-setup.md) · Next: [Private or public access](private-or-public.md)
