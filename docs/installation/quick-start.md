# Quick start

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

From an empty server to a protected website, with only the commands you need. [First setup](first-setup.md) explains the same steps in detail.

The example protects an application that runs on the same server at `127.0.0.1:3000`. Replace these values with your own:

| Example | Your value |
|---|---|
| `shop` | A short name for your application |
| `shop.example.com` | The domain that visitors use |
| `waf.example.com` | Another domain, for the web panel |
| `127.0.0.1:3000` | Where your application runs |
| `203.0.113.7` | The IP address of your own internet connection, not of the server |

## Before you start

- A Linux server with an amd64 or arm64 processor, and `sudo`.
- Ports 80 and 443 are open in the firewall, and no other program uses them. [How to free them](linux-packages.md#step-3-free-the-ports).
- An authenticator app on your phone.

## 1. Point your domains to the server

At your DNS provider, make an `A` record for `shop.example.com` and one for `waf.example.com`, both with the public IP address of the server. Any DNS provider works. With [many of them](../tutorial/web/dns.md#connect-a-provider), Rakitra WAF can also make the records for you later.

Do you want to hide that address behind Cloudflare or another CDN? You can turn that on now, and do the extra commands in step 7.

## 2. Install and start

```sh
curl -fsSL https://waf.rakitra.app/install.sh | sudo sh
sudo systemctl enable --now rakitra-waf
sudo rakitra-waf status
```

`status` shows `● Online`. On Alpine, start it with `rc-update add rakitra-waf` and `rc-service rakitra-waf start`.

## 3. Create your account

```sh
sudo rakitra-waf init
```

Scan the QR code with your phone, and keep the recovery codes in a safe place.

## 4. Add your application

```sh
sudo rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000
sudo rakitra-waf app check shop
```

`app check` visits your application through the firewall, and sends one harmless sample attack.

## 5. Turn on HTTPS

```sh
sudo rakitra-waf app set shop --acme --accept-terms --email you@example.com
sudo rakitra-waf app list
```

The certificate from Let's Encrypt is free, comes within a minute or so, and is renewed for you. `--accept-terms` accepts [their terms](https://letsencrypt.org/repository/). `app list` shows the state.

## 6. Open the web panel

```sh
sudo rakitra-waf panel open waf.example.com --accept-terms --allow 203.0.113.7
sudo rakitra-waf panel status
```

When the certificate is there, open `https://waf.example.com` and sign in.

## 7. Only with a CDN: name its addresses

Skip this step when your DNS records lead straight to the server. For Cloudflare, run this on the server:

```sh
V4="$(curl -fsSL https://www.cloudflare.com/ips-v4)"
V6="$(curl -fsSL https://www.cloudflare.com/ips-v6)"
sudo rakitra-waf app set shop --trusted-proxy "$V4" --trusted-proxy "$V6" client_ip.header=cf-connecting-ip
sudo rakitra-waf panel open waf.example.com --trusted-proxy "$V4" --trusted-proxy "$V6" --client-ip-header cf-connecting-ip
```

In Cloudflare, set the encryption mode to **Full (strict)** once both certificates are there. [Behind a CDN or proxy](cdn.md) has other providers, and how to keep the address of the server hidden.

## 8. Start to block

Until now, attacks are only recorded. Look at what was found for a few days, then:

```sh
sudo rakitra-waf stats --since 7d
sudo rakitra-waf false-positive list
sudo rakitra-waf app mode shop block
```

To go back at once: `sudo rakitra-waf app mode shop detect`. [Move from detect to block](first-setup.md#step-6-move-from-detect-to-block) shows how to check that no real visitor is blocked.

## Are you done?

```sh
sudo rakitra-waf doctor
```

It looks for mistakes and ways around the firewall, and says how to fix them. If a step did not work, see [Troubleshooting](../troubleshooting.md). Then set up [backups](../tutorial/cli/backup-and-restore.md).

---

Previous: [Installation](README.md) · Next: [Linux packages](linux-packages.md)
