# Getting started with the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

This page is about connecting, and about the habits that all commands share. The same topic for the [TUI](../tui/getting-started.md) and the [web panel](../web/getting-started.md).

## Your first commands

Run these on the server where Rakitra WAF is installed. After a package install, put `sudo` in front.

1. Check that the service is running:

   ```sh
   rakitra-waf status
   ```

2. See your applications:

   ```sh
   rakitra-waf app list
   ```

3. Get help. `--help` works after every command, also after a group such as `app`:

   ```sh
   rakitra-waf --help
   rakitra-waf app --help
   rakitra-waf app add --help
   ```

`rakitra-waf --version` prints the version. The commands for daily work talk to the running service. Only `run`, `init`, `restore`, `config check`, `rule-set check`, `cluster init`, `cluster add-node`, `update install`, `update rollback`, and `completions` do something on this computer itself.

## Which server a command talks to

On the server itself, commands use a Unix socket, `/run/rakitra-waf/admin.sock`. Only root and the user that the service runs as can open it. That is why you need `sudo`. No password is asked, and you have all rights of an admin.

From another computer, use the address of the panel. This only works after [remote access](../../configuration/server.md#remote-access) is on. You sign in once with [`login`](#login), then add `--server` to each command:

```sh
rakitra-waf login https://waf.example.com
rakitra-waf app list --server https://waf.example.com
```

To leave out `--server`, set it for your terminal:

```sh
export RAKITRA_WAF_SERVER=https://waf.example.com
rakitra-waf app list
```

## Common options

These work with almost every command, so the other pages do not repeat them.

| Option | Environment variable | Meaning |
|---|---|---|
| `--socket <SOCKET>` | `RAKITRA_WAF_SOCKET` | Unix socket of the service on this server. Default: `/run/rakitra-waf/admin.sock` |
| `--server <URL>` | `RAKITRA_WAF_SERVER` | Address of a server on another computer |
| `--fingerprint <SHA256>` | `RAKITRA_WAF_FINGERPRINT` | Trust only the certificate with this fingerprint. For a server with its own certificate |
| `--json` | none | Print the answer as JSON, for scripts |
| `--time-zone <TIME_ZONE>` | `RAKITRA_WAF_TIME_ZONE` | Show times in this zone, such as `Asia/Jakarta`. Default: the zone of your computer |
| `-h`, `--help` | none | Explain the command |

There are two more environment variables. `RAKITRA_WAF_TOKEN` holds an [API token](users-tokens-and-audit.md#token-add) for scripts, and `RAKITRA_WAF_CONFIG` holds the path of the configuration file for `run`, `config check`, and `restore`.

`--socket` wins over `--server`, and an option wins over an environment variable.

An example with a time zone:

```sh
rakitra-waf events list --time-zone Asia/Jakarta
```

## How a change is confirmed

A command that changes the configuration first shows what will change. Lines with `+` are new and lines with `-` disappear. Then it asks. Only `y` or `yes` goes on.

```console
$ rakitra-waf app set shop threshold=4
--- active
+++ new
@@ -94,3 +94,4 @@
   - name: shop
     domains: [shop.example.com]
     upstreams: ["127.0.0.1:3000"]
+    threshold: 4
Apply this change? [y/N] y
Applied as version 10.
```

| Option | What it does |
|---|---|
| `--dry-run` | Shows the change and stops. Use it when you want to look first |
| `--yes` | Applies the change without asking. For scripts |
| `--accept-loosening` | Together with `--yes`: also accepts a change that weakens protection |
| `--note <NOTE>` | Text for the [history](configuration-and-history.md#config-history), such as a ticket number |

`--yes` and `--dry-run` cannot be used together.

A change that weakens protection is refused with `--yes` alone, so a script cannot do it by accident:

```console
$ rakitra-waf app set shop threshold=7 --yes
Failed: this change weakens protection:
- application shop: threshold 5 becomes 7
Add --accept-loosening if you accept it
```

If this is what you want, repeat the command with `--accept-loosening`:

```console
$ rakitra-waf app set shop threshold=7 --yes --accept-loosening
Applied as version 4.
```

Without `--yes`, the command shows the same warning and lets you decide.

## Durations

Write a number and `h` for hours or `d` for days: `12h`, `7d`, `90d`. Weeks and minutes are not accepted:

```console
$ rakitra-waf events list --since 1w
error: invalid value '1w' for '--since <SINCE>': write hours or days, e.g. 12h or 7d

For more information, try '--help'.
```

## Output as JSON

Add `--json` to get data that a program can read. Times are milliseconds since 1970 in UTC. The names are the same as in the [HTTP API](../../api/README.md).

```console
$ rakitra-waf status --json
{"status":"ok","version":"1.0.0","uptime_seconds":19,"apps":1}
```

With [jq](https://jqlang.github.io/jq/) you can pick out what you need. This prints each application that is not in block mode:

```sh
rakitra-waf app list --json | jq -r '.[] | select(.mode != "block") | .name'
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | It worked |
| `1` | It failed, or you answered no. Also when a check finds a problem: `app probe`, `app check`, `rule test`, `config check`, and a critical finding of `doctor` |
| `2` | The command is written wrong, for example an option that does not exist |

An error starts with `Failed:` and says what to do when that is known. A script can use the code:

```sh
if ! rakitra-waf status > /dev/null; then
  echo "Rakitra WAF is not running"
fi
```

## In a script

1. [Create a token](users-tokens-and-audit.md#token-add) with only the permissions that the script needs.
2. Give it to the script through the environment, so that it does not show up in the list of running programs.
3. Use `--yes` for changes and `--json` for data.

```sh
export RAKITRA_WAF_SERVER=https://waf.example.com
export RAKITRA_WAF_TOKEN=$(cat /run/secrets/rakitra-token)
rakitra-waf access add 203.0.113.9 --reason "Reported by the mail server" --expires 24h --yes
```

A script on the server itself can use the socket and needs no token.

## status

Shows whether the service is running, its version, how many applications it has, and how long it runs.

```
rakitra-waf status [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf status
● Online
Version       1.0.0
Applications  1
Uptime        19 seconds
```

When the service is not running, or you left out `sudo`, you see this:

```console
$ rakitra-waf status
Failed: cannot connect to /run/rakitra-waf/admin.sock: No such file or directory (os error 2). Check that the rakitra-waf service is running
```

Start it with `sudo systemctl start rakitra-waf`, or read [Troubleshooting](../../troubleshooting.md).

## init

Creates the first admin account. Use it once, right after the install. It asks for a name, an email address, and a password of at least 12 characters. Then it shows a QR code for your authenticator app, asks for the code that the app shows, and prints 10 recovery codes.

```
rakitra-waf init [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--web` | off | Only create a setup token, then continue in the web panel. |
| `--token <TOKEN>` | not set | Continue an invitation from `user invite` or `user reset` in this terminal. |

```console
$ rakitra-waf init
Creating an account: admin.
Name: Alex Doe
Email: alex@example.com
Password (at least 12 characters):
Repeat password:

Scan this with your authenticator app:

  (QR code)

Or type this key: ABCD EFGH IJKL MNOP

6-digit code from your authenticator app: 647391

Account alex@example.com is ready.
Save these recovery codes. Each one works once if you lose your phone,
and they will not be shown again:

  nh2z-52kn-bb64-k8d6
  kuba-wpqw-m0ph-5j8p
  ...
```

If the QR code looks broken, make the window larger and run the command again. From about 90 columns and 51 lines it is drawn in a way that works with every font. You can also type the key into the app.

Keep the recovery codes away from your phone, for example in a password manager or on paper.

To choose the password in a browser instead, ask for a token and open the `/setup` page of the panel:

```sh
rakitra-waf init --web
```

Someone who received an [invitation](users-tokens-and-audit.md#user-invite) can also use it in a terminal on the server:

```sh
rakitra-waf init --token 75918e15d896ba9f...
```

## login

Signs you in to a server on another computer. It asks for your email address, password, and the 6-digit code of your authenticator app. A recovery code works too.

```
rakitra-waf login [OPTIONS] <SERVER>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<SERVER>` | required | Server address, e.g. https://waf.example.com. |

`--fingerprint` is the SHA-256 fingerprint of the certificate of that server. `rakitra-waf doctor` on the server shows it.

```console
$ rakitra-waf login https://waf.example.com
The certificate of https://waf.example.com is not known yet: self-signed certificate.
SHA-256 fingerprint:

  4f1c0a...

Compare it with the output of `rakitra-waf doctor` on the server.
Exactly the same? Type yes to trust it: yes
Email: alex@example.com
Password:
6-digit code, or a recovery code: 365222
Signed in to https://waf.example.com. The session ends after 12 hours, or 1 hour of inactivity.
Use it with --server https://waf.example.com, for example: rakitra-waf status --server https://waf.example.com
```

The question about the certificate only comes the first time, and only when your computer does not trust the certificate already. Compare the whole fingerprint. If the certificate changes later, the CLI refuses to connect and says so. Ask the admin of the server before you accept the new one.

The session is stored in `~/.config/rakitra-waf/servers.json`. `login` needs a terminal. A script uses a [token](#in-a-script).

## logout

Ends the session on the other server, and removes it from your computer.

```
rakitra-waf logout [OPTIONS] <SERVER>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<SERVER>` | required | Server address, e.g. https://waf.example.com. |

```console
$ rakitra-waf logout https://waf.example.com
The session on https://waf.example.com has ended.
```

If the server cannot be reached, the session is still removed from your computer. On the server it ends by itself.

## panel open

Opens the web panel on a domain, for other computers. It is not needed for an SSH tunnel.

```
rakitra-waf panel open [OPTIONS] <NAMES>...
```

| Option | Default | Meaning |
|---|---|---|
| `<NAMES>...` | required | Domains that point to this server. An IP address works too, but then without Let's Encrypt |
| `--allow <ALLOW>` | the current ones | IP or network that may connect. Can be used more than once |
| `--allow-everyone` | off | Let every address connect |
| `--trusted-proxy <LIST>` | the current ones | IPs or networks of the [CDN or proxy in front](../../installation/cdn.md), separated by spaces, commas, or lines. Can be used more than once |
| `--client-ip-header <HEADER>` | the current one, or `x-forwarded-for` | Header in which it sends the address of the visitor, such as `cf-connecting-ip` |
| `--direct` | off | No CDN or proxy is in front any more |
| `--listen <LISTEN>` | the current one, or the first of `proxy.listen_tls` | IP and port. Without `proxy.listen_tls`, or with an IP address as name, it is `0.0.0.0:9443` |
| `--acme` | off | Use Let's Encrypt from now on |
| `--accept-terms` | off | Accept the terms of Let's Encrypt, and use it. Needed once per server |
| `--email <EMAIL>` | empty | Email address for Let's Encrypt |
| `--own-certificate` | off | Do not use Let's Encrypt. The server makes a certificate, or keeps the one that is in the configuration. Browsers warn about the first kind |
| `--certificate <FILE>` | absent | PEM file with your own certificate and its intermediates, copied to the server |
| `--key <FILE>` | absent | PEM file with its private key |

Without a choice, the certificate stays as it is. The first time, it comes from Let's Encrypt.

It also has the [common options](#common-options) and [asks before it changes something](#how-a-change-is-confirmed). With `--yes`, add `--accept-loosening`, because more people can try to sign in.

```sh
sudo rakitra-waf panel open waf.example.com --accept-terms --allow 203.0.113.7
```

`--allow` takes the address you visit from, not the one of the server. Without it, everyone on the internet can try to sign in.

The panel opens at once. Only with an address of its own, such as `0.0.0.0:9443`, it needs a restart, and that port has to be open in the firewall. To move a panel from there to the usual HTTPS port, add `--listen 0.0.0.0:443`, and restart once to close the old port.

## panel status

Shows the address of the panel, who may connect, and the state of the certificate. When Let's Encrypt gave none, it says why, and when it is tried again.

```sh
sudo rakitra-waf panel status
```

## panel close

Closes the panel for other computers. An SSH tunnel still works.

```sh
sudo rakitra-waf panel close
```

## panel vpn open

Opens the web panel by IP [inside of a VPN](../../installation/private-or-public.md#panel-only-in-the-vpn), without a domain or a certificate. It works at once.

```
rakitra-waf panel vpn open [OPTIONS] <ADDRESS>
```

| Option | Default | Meaning |
|---|---|---|
| `<ADDRESS>` | required | Address of this server in the VPN. Public addresses are refused |
| `--allow <ALLOW>` | the current ones | Device or network of the VPN that may connect. Can be used more than once |

It also has the [common options](#common-options) and [asks before it changes something](#how-a-change-is-confirmed).

```sh
sudo rakitra-waf panel vpn open 10.8.0.1 --allow 10.8.0.2
```

## panel vpn status

Shows whether the panel is open in the VPN, and the private addresses of the server to choose from.

```sh
sudo rakitra-waf panel vpn status
```

## panel vpn close

Closes the panel in the VPN. The other ways stay as they are.

```sh
sudo rakitra-waf panel vpn close
```

## tui

Opens the terminal interface, which has its own [tutorial](../tui/README.md).

```
rakitra-waf tui [OPTIONS]
```

It has no options of its own.

```sh
rakitra-waf tui
rakitra-waf tui --server https://waf.example.com
```

## run

Starts the proxy and the panel. systemd and the container do this for you. You only type it yourself when you run from source or want to see the log on your screen.

```
rakitra-waf run [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--config <CONFIG>` | `/etc/rakitra-waf/rakitra-waf.yaml` | Configuration file to read. |

```sh
rakitra-waf run --config ./rakitra-waf.yaml
```

It keeps running until you press Ctrl+C. If the file has an error, it prints the error and stops.

## completions

Prints a script that lets your shell complete commands when you press Tab.

```
rakitra-waf completions [OPTIONS] <SHELL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<SHELL>` | required | The shell you use. One of `bash`, `elvish`, `fish`, `powershell`, `zsh` |

Bash:

```sh
rakitra-waf completions bash | sudo tee /etc/bash_completion.d/rakitra-waf > /dev/null
```

Zsh:

```sh
mkdir -p ~/.zfunc
rakitra-waf completions zsh > ~/.zfunc/_rakitra-waf
```

Then add `fpath+=~/.zfunc` to `~/.zshrc`, above the line with `compinit`.

Fish:

```sh
rakitra-waf completions fish > ~/.config/fish/completions/rakitra-waf.fish
```

PowerShell and Elvish work the same way: add the output to your profile. Open a new terminal, type `rakitra-waf ap`, and press Tab.

---

Previous: [CLI tutorial](README.md) · Next: [Applications in the CLI](applications.md)
