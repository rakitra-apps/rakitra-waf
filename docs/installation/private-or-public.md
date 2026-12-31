# Private or public access

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

You decide two things on their own: who can open the web panel, and who can open each application. One server can have a public website, an internal application, and a panel that only you can reach.

The examples use a VPN with the network `10.8.0.0/24`, in which the server has the address `10.8.0.1`. Every VPN that gives the server an address works, such as WireGuard, OpenVPN, or Tailscale. See yours with `ip -brief address`.

The commands show what will change, and ask before they apply it. Answer `y`.

## Choose how to open the panel

| I want | Way | Who can see the sign-in page |
|---|---|---|
| The least work, and only for people with SSH | [SSH tunnel](#panel-with-an-ssh-tunnel) | Nobody on the internet |
| The panel for a team with a VPN | [VPN only](#panel-only-in-the-vpn) | Only the devices in `--allow` |
| The panel from a fixed office address | [Your own domain](first-setup.md#on-your-own-domain) | Only the addresses in `--allow` |
| The panel from the office through a CDN, and from the VPN | [CDN and VPN together](#cdn-and-vpn-together) | Only the addresses in `--allow` |

If you are not sure, make your website public and keep the panel behind the SSH tunnel. It works right after the installation, and you can change it at any time.

The tunnel always works, whichever way you add.

## Panel with an SSH tunnel

Nothing has to be set up. On your own computer:

```sh
ssh -L 9180:127.0.0.1:9180 you@your-server
```

Leave the window open, and open <http://127.0.0.1:9180>.

If the panel was open in another way before, close that:

```sh
sudo rakitra-waf panel close
```

A panel with a port of its own, such as 9443, also needs `sudo systemctl restart rakitra-waf`.

## Panel only in the VPN

The panel opens by IP, at port 9180. The VPN encrypts the connection, so there is no certificate and no warning in the browser.

1. Look for the address of the server in the VPN:

   ```sh
   sudo rakitra-waf panel vpn status
   ```

2. Open the panel there, for some devices or for the whole VPN:

   ```sh
   sudo rakitra-waf panel vpn open 10.8.0.1 --allow 10.8.0.2 --allow 10.8.0.3
   ```

3. If your firewall is `ufw`, let the VPN in. Replace `wg0` with the name of your VPN interface:

   ```sh
   sudo ufw allow in on wg0 to any port 9180 proto tcp
   ```

4. Turn on the VPN on your computer, and open `http://10.8.0.1:9180`.

It works at once, and next to every other way in this list. Rakitra WAF listens only on the address in the VPN, so the port is not open on the internet. It refuses public addresses, and the address that leads to the internet. In the web panel, it is under Server, Remote access, `Open in the VPN`.

> [!WARNING]
> Only use the address of a VPN. In an ordinary network, such as the one of an office, others could read your password on the way.

### A name and a certificate without a warning

With a domain at one of the [supported DNS providers](../tutorial/web/dns.md#connect-a-provider), Rakitra WAF does the DNS record and the certificate itself. Nobody has to change a `hosts` file, and the server does not have to be reachable from the internet.

1. [Connect your account](../tutorial/web/dns.md#connect-a-provider).
2. Let the domain lead to the address of the panel in the VPN:

   ```sh
   sudo rakitra-waf dns link waf.example.com --vpn
   ```

3. Open the panel on that domain, for the network of the VPN. The certificate comes after a minute or so:

   ```sh
   sudo rakitra-waf panel open waf.example.com --allow 10.8.0.0/24 --acme --accept-terms
   ```

4. If your firewall is `ufw`, let the VPN reach HTTPS. Replace `wg0` with the name of your VPN interface:

   ```sh
   sudo ufw allow in on wg0 to any port 443 proto tcp
   ```

Then open `https://waf.example.com` in the VPN. The address in the record is visible to everyone, but only the VPN can reach it.

Some routers and DNS servers hide answers with private addresses. If the name is not found on one network, use another DNS server there, such as `1.1.1.1`.

#### With another DNS provider

Use a certificate that you already have for the name, from your company or another tool:

1. Run this with the certificate and its key. They are copied to the server, where only the service can read them:

   ```sh
   sudo rakitra-waf panel open waf.internal.example.com --allow 10.8.0.0/24 \
     --certificate panel.pem --key panel.key
   ```

   If another program renews the files, name them under [`remote.certificate` and `remote.key`](../configuration/server.md#remote-access) instead. The server notices new ones by itself.

2. Let the name lead to `10.8.0.1`, in the DNS of your VPN or in the `hosts` file of each computer.

Then open `https://waf.internal.example.com`.

## CDN and VPN together

The panel has a domain behind the [CDN](cdn.md). People in the office come through the CDN, and people in the VPN go straight to the server.

1. Allow both the office and the VPN. This is the command for Cloudflare. Replace `203.0.113.7` with the address of the office:

   ```sh
   V4="$(curl -fsSL https://www.cloudflare.com/ips-v4)"
   V6="$(curl -fsSL https://www.cloudflare.com/ips-v6)"
   sudo rakitra-waf panel open waf.example.com --accept-terms \
     --allow 203.0.113.7 --allow 10.8.0.0/24 \
     --trusted-proxy "$V4" --trusted-proxy "$V6" --client-ip-header cf-connecting-ip
   ```

2. On computers in the VPN, let the domain lead to the address of the server in the VPN. Use the DNS of your VPN, or add this line to the `hosts` file:

   ```text
   10.8.0.1 waf.example.com
   ```

   Without it, they come through the CDN with their ordinary address, and are refused.

3. If your firewall lets only the CDN in on port 443, also let the VPN in:

   ```sh
   sudo ufw allow in on wg0 to any port 443 proto tcp
   ```

Everybody opens `https://waf.example.com`.

> [!WARNING]
> Do not add the network of the VPN to `--trusted-proxy`. Whoever is in that list can claim to have any address.

## Make an application private

Applications are public unless you say otherwise. This one can only be opened from the VPN:

```sh
sudo rakitra-waf app set internal access.default=deny access.allow='["10.8.0.0/24"]'
sudo rakitra-waf app mode internal block
```

> [!WARNING]
> The second command is needed. In detect mode, Rakitra WAF only records, so everybody can still open the application.

Test it from a computer outside the VPN. It has to see the block page:

```sh
curl -I https://internal.example.com
```

People in the VPN have to reach the address of the server in the VPN, as in [step 2 above](#cdn-and-vpn-together). For HTTPS on a name that only exists in the VPN, use [your own certificate](first-setup.md#your-own-certificate).

To let in people from anywhere after they sign in, put a [sign-in page](../tutorial/cli/bots-limits-and-gate.md#put-a-password-in-front) in front instead. It also works in detect mode.

## Go back

| From | Command |
|---|---|
| Panel in the VPN, by IP | `sudo rakitra-waf panel vpn close` |
| Panel on a domain | `sudo rakitra-waf panel close`. With a port of its own, such as 9443, also `sudo systemctl restart rakitra-waf` |
| Private application | `sudo rakitra-waf app set internal access.default=allow access.allow=[]` |

## When it does not work

| What you see | Cause | What to do |
|---|---|---|
| The browser gets no answer on port 9180 | The VPN is off, your address is not in `--allow`, or a firewall closes the port | Look at your address in the VPN, and at `sudo rakitra-waf panel vpn status` |
| `waiting for the address` in `panel vpn status` | The VPN on the server is off, or it has another address there | Turn it on. The panel opens by itself |
| `Your address ... may not open this panel` | You came outside of the VPN | Check where the domain leads: `getent hosts waf.example.com` |
| The service does not start, and the log says `cannot be used` | `--listen` has the address of the VPN, and the VPN is off | Turn the VPN on. Then use [`panel vpn open`](#panel-only-in-the-vpn) instead |
| Everybody can open the private application | It is in detect mode | `sudo rakitra-waf app mode internal block` |

---

Previous: [Behind a CDN or proxy](cdn.md) · Next: [Upgrade and uninstall](upgrade-and-uninstall.md)
