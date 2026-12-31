# First setup

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

This page takes you from a fresh installation to an application that is protected. Follow the steps in order. The example is an application named `shop` on `shop.example.com` that runs on the same server on port 3000.

Commands on the server need `sudo` after a package install.

## Step 1: create your account

There is no default password. Create the first admin on the server:

```sh
sudo rakitra-waf init
```

The command asks for these things:

1. Your name.
2. Your email address. You sign in with it. No email is sent.
3. A password of at least 12 characters, twice. You do not see what you type.
4. A code. Scan the QR code with an authenticator app on your phone, such as Google Authenticator, Aegis, or 1Password, then type the 6 digits that the app shows.

At the end you see ten recovery codes:

```console
Account alex@example.com is ready.
Save these recovery codes. Each one works once if you lose your phone,
and they will not be shown again:

  nh2z-52kn-bb64-k8d6
  kuba-wpqw-m0ph-5j8p
  ...
```

Save them in a password manager or on paper, not on the same phone.

To create the account in the browser instead, run `sudo rakitra-waf init --web`. It prints a token. Open the panel as in step 2 and paste the token there.

## Step 2: open the web panel

Choose one of two ways.

### On your own domain

1. Make a DNS record, such as `waf.example.com`, that points to the server. Let visitors use other domains for your applications.
2. Ports 80 and 443 have to be open in the firewall of the server. Let's Encrypt checks the domain on port 80. The panel needs no port of its own: Rakitra WAF recognizes it by its domain.
3. Open the panel. Replace `203.0.113.7` with the IP address that you visit from, or the network of your office or VPN. It is not the address of the server:

   ```sh
   sudo rakitra-waf panel open waf.example.com --accept-terms --allow 203.0.113.7
   ```

   `--accept-terms` means that you accept the [terms of Let's Encrypt](https://letsencrypt.org/repository/). It is needed once per server. You see the lines that change in the configuration file, and have to agree that the panel becomes reachable.

4. Look at the state. The certificate comes within two minutes or so:

   ```sh
   sudo rakitra-waf panel status
   ```

5. Open `https://waf.example.com`, and sign in with your email address, your password, and a code from the app.

> [!NOTE]
> With a CDN such as Cloudflare in front, the panel also needs the addresses of the CDN. Otherwise `--allow` refuses you. [Behind a CDN or proxy](cdn.md) has the command.

If the page says `Your address ... may not open this panel`, you visit from another address than you allowed. Run the command again with the address on that page.

To open the panel only in a VPN, or in a VPN and through a CDN, follow [Private or public access](private-or-public.md).

A VPN that ends on this same server is a special case. Your computer may reach the public address of the server outside the VPN, so the panel sees your ordinary address. To come in through the VPN, let the domain lead to the address that the server has inside the VPN, for example with [a DNS record](private-or-public.md#a-name-and-a-certificate-without-a-warning).

[All options](../tutorial/cli/getting-started.md#panel-open), for example for your own certificate, are in the CLI tutorial.

### With an SSH tunnel

Nothing has to be opened. The panel is at `http://127.0.0.1:9180` and only accepts connections from the server itself. From your own computer:

```sh
ssh -L 9180:127.0.0.1:9180 you@your-server
```

Leave this window open, and open <http://127.0.0.1:9180> in your browser.

You can also do everything on the command line, or in the terminal interface with `sudo rakitra-waf tui`.

## Step 3: add your application

In the panel, open **Applications**, choose **Add application**, and follow the five steps. The [web panel tutorial](../tutorial/web/applications.md) explains each field.

On the command line, first check that your application answers:

```sh
sudo rakitra-waf app probe 127.0.0.1:3000
```

Then add it:

```sh
sudo rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000 --profile general
```

You see the lines that will be added to the configuration file, and a question. Type `y` and press Enter.

`--profile` adds rules for what your application is built with, such as `wordpress` or `laravel`. [All profiles](../tutorial/cli/applications.md#profiles) are in the CLI tutorial. `general` is fine for everything else.

A new application only records attacks. Nothing is blocked yet.

Now test it:

```sh
sudo rakitra-waf app check shop
```

This opens your application through the firewall, once normally and once with a harmless sample attack. It works before you change DNS.

### The address of your visitors

Your application now sees connections from Rakitra WAF. The address of the visitor is in the header `X-Forwarded-For`. [What your application knows about a visitor](../configuration/visitor-information.md) shows how to read it in Laravel, WordPress, Express, Django, and others.

### Behind a CDN or load balancer

When a service such as a CDN stands in front of your server, every visitor seems to have the address of that service. [Behind a CDN or proxy](cdn.md) shows how to tell Rakitra WAF which addresses belong to it, for Cloudflare and others.

## Step 4: send visitors to it

Change the DNS record of `shop.example.com` so that it points to the server with Rakitra WAF. When your application was on the same server before, there is nothing to change.

It can take some hours until all visitors use the new address. `sudo rakitra-waf app check shop` shows whether DNS points to this server.

## Step 5: turn on HTTPS

Without HTTPS, passwords can be read on the way. Choose one of two ways. The packages already listen on port 443.

### Let's Encrypt

Free certificates that are renewed by themselves. DNS must already point to this server, and port 80 must be open to the internet. Neither is needed when a [DNS provider](../tutorial/web/dns.md#connect-a-provider) with the domain is connected.

```sh
sudo rakitra-waf app set shop --acme --accept-terms --email you@example.com
```

`--accept-terms` means that you accept the [terms of Let's Encrypt](https://letsencrypt.org/repository/). It is needed once per server. The certificate comes within a minute or so. `sudo rakitra-waf app list` shows its state.

Wildcard domains such as `*.example.com` are not possible.

### Your own certificate

```sh
sudo rakitra-waf app set shop --certificate shop.pem --key shop.key
```

`shop.pem` holds your certificate and the certificates between yours and the issuer. Both files are copied to the server. Remember to do this again before the certificate ends.

### After that

Visitors on HTTP are sent to HTTPS. When HTTPS has worked well for a few weeks, you can turn on HSTS. Browsers then never use HTTP for your site, and remember that for a year:

```sh
sudo rakitra-waf app set shop tls.hsts=true
```

## Step 6: move from detect to block

Your application is in detect mode. Attacks are recorded and still reach it. Most people hesitate to change this, because real customers could be blocked. Do it in this order.

1. Wait a few days, so that you see normal traffic. A week is good.

2. Look for ways around the firewall, and fix what it finds:

   ```sh
   sudo rakitra-waf doctor
   ```

3. Read what was recorded:

   ```sh
   sudo rakitra-waf stats --since 7d
   sudo rakitra-waf events list --since 7d
   sudo rakitra-waf false-positive list
   ```

4. For each real visitor in that list, add an exception. Use the ID from the list:

   ```sh
   sudo rakitra-waf exception add --event RKT-B31C-CCF1 --expires 30d --reason "Order notes contain ../"
   ```

5. Try it on the recorded requests. Nothing is sent to your application:

   ```sh
   sudo rakitra-waf replay --app shop --since 7d --enforce
   ```

   Look at the requests that would be blocked. When there are normal ones among them, go back to point 4.

6. Turn on blocking:

   ```sh
   sudo rakitra-waf app mode shop block
   ```

7. Watch it for a while:

   ```sh
   sudo rakitra-waf events tail --app shop
   ```

If something goes wrong, go back at once:

```sh
sudo rakitra-waf app mode shop detect
```

## Step 7: prepare for a bad day

- Set up [backups](../tutorial/cli/backup-and-restore.md) and keep a copy on another computer.
- Set up [notifications](../tutorial/cli/notifications-metrics-and-syslog.md), so you hear about a spike in attacks or an application that is down.
- [Invite a second admin](../tutorial/cli/users-tokens-and-audit.md#user-invite), so that you are not the only one who can get in.

Now choose how you want to work every day: with the [CLI](../tutorial/cli/README.md), the [TUI](../tutorial/tui/README.md), or the [web panel](../tutorial/web/README.md).

---

Previous: [From source](from-source.md) · Next: [Behind a CDN or proxy](cdn.md)
