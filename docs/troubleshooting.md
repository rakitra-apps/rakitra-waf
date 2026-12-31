# Troubleshooting

[Rakitra WAF documentation](README.md)

Start with these two commands on the server. The first says whether the service runs, the second looks for settings that weaken the protection and says how to fix them.

```sh
sudo rakitra-waf status
sudo rakitra-waf doctor
```

The service log usually has the exact reason of a failure:

```sh
sudo journalctl -u rakitra-waf -n 50      # Linux package
docker compose logs rakitra-waf           # Docker
```

## The service does not start

| Log or symptom | Cause | What to do |
|---|---|---|
| `port 80 (0.0.0.0:80) cannot be used` | Another program uses the port, such as nginx or Apache | Find it with `sudo ss -ltnp 'sport = :80'`. Stop it, or give it another port and use that as the upstream |
| A message with a name such as `apps[0].domains` | A mistake in the configuration file | Run `sudo rakitra-waf config check`. It names the place and the reason |
| It fails after an update | The new version does not run here | Go back: [`update rollback`](tutorial/cli/updates.md#update-rollback) |

## Commands do not work

| Message | Cause | What to do |
|---|---|---|
| `cannot connect to ...`, with `Permission denied` | Only `root` and the group of the service may use the socket | Put `sudo` in front |
| `cannot connect to ...`, with `No such file or directory` | The service is not running, or uses another socket | Start the service. If the socket is elsewhere, give `--socket` or set `RAKITRA_WAF_SOCKET` |
| `the certificate of ... is not trusted` | The server made its own certificate | Compare the fingerprint in the message with the one that `sudo rakitra-waf doctor` shows on that server. If they are the same, add `--fingerprint` with it to [`login`](tutorial/cli/getting-started.md#login) |
| `the certificate of ... has changed` | The certificate was renewed, or someone is between you and the server | Ask the admin of that server for the new fingerprint before you accept it |
| `the server did not answer within ...` | The server is overloaded, or a firewall drops the connection | Try the command on the server itself |

## The panel does not open

| Symptom | Cause | What to do |
|---|---|---|
| The browser cannot connect to `http://your-server:9180` | The panel only listens on the server itself | Open an [SSH tunnel](tutorial/web/getting-started.md#open-the-panel), or [open the panel on a domain](installation/first-setup.md#on-your-own-domain) |
| The tunnel is open, and the page still does not load | `admin.web_ui` is `false`, or `admin.listen` has another port | Look at the `admin` section of the configuration file |
| Remote access does not answer | Your address is not in `admin.remote.allow`, or a firewall blocks the port | Add your address, and open the port in the firewall |
| The page says that the request came through a CDN or proxy, or the CDN shows an error | The panel does not know the CDN, or the CDN does not use HTTPS | See [Behind a CDN or proxy](installation/cdn.md#when-it-does-not-work) |
| The page of remote access is refused for its name | The name in the address bar is not in `admin.remote.names` | Add it, then restart the service |

## You cannot sign in

| Symptom | Cause | What to do |
|---|---|---|
| Your password is right, and you have to wait | Five wrong attempts. The delay is 1 to 15 minutes | Wait |
| The code from your app is refused | The clock of your phone or of the server is wrong | Turn on automatic time on both. On the server, check `timedatectl` |
| You lost your password or phone | | An admin makes a new link: [`user reset`](tutorial/cli/users-tokens-and-audit.md#user-reset). On the server, `sudo rakitra-waf user reset EMAIL` always works, also for the last admin |
| The invitation link no longer works | It is used, or older than 24 hours | Ask an admin for a new one |

## Visitors see an error

The status tells you who made the error and why. Look it up here:

| Status | Cause | What to do |
|---|---|---|
| 400 | The request is malformed, or its length can be read in two ways | Usually a scanner. If it is your own program, look at its headers |
| 403, with an ID | A rule or list blocked the request | [A normal request is blocked](#a-normal-request-is-blocked) |
| 408 | The body of the request did not arrive completely in time | Usually a bad connection of the visitor |
| 413 | The body is larger than allowed | Raise `limits.body_bytes` for files, or `limits.text_bytes` for forms and JSON. [All limits](configuration/apps.md#limits) |
| 414 | The address is too long | Raise `limits.url_bytes` |
| 415 | The body is compressed in a way that cannot be inspected | Send gzip, deflate, or no compression |
| 421 | The domain is not in any application, or differs from the one in the TLS handshake | Add the domain to the application |
| 429 | The visitor sent too many requests, or had too many failed logins | Raise the [rate limit](configuration/apps.md#rate-limits), or [unlock the visitor](tutorial/cli/applications.md#app-unlock) |
| 431 | The headers are too large, often because of many cookies | Raise `limits.header_bytes` or `limits.headers` |
| 502 | No upstream can be reached | [Status 502](#status-502) |
| 503 | See below | [Status 503](#status-503) |

### Status 502

Your application does not answer. Test the connection from the server:

```sh
sudo rakitra-waf app list
sudo rakitra-waf app probe 127.0.0.1:3000
```

If the probe fails, start your application or correct the address. In Docker, `127.0.0.1` is the container of Rakitra WAF itself, so use the name of the other service, such as `shop:3000`. If the probe works and visitors still see 502, the [health check](configuration/apps.md#upstreams) may ask for a page that does not exist.

### Status 503

| Cause | How to recognize it | What to do |
|---|---|---|
| A waiting room is full | The visitor sees a page with a place in the queue | This is how a [waiting room](configuration/apps.md#waiting-room) works. Raise the number of visitors if your application can take more |
| Too many large requests at once | The log says `body memory is used up` | Raise `proxy.body_memory_mb` |
| The inspection took longer than `limits.inspection_ms`, or failed | The log has an error from the engine | Raise the limit. If it failed, report it as a bug. [`on_engine_error: pass`](configuration/apps.md#basics) lets such requests through without inspection |

If your application itself answers 503, the visitor sees that answer. Compare with a request straight to the application.

## A normal request is blocked

1. Ask the visitor for the ID on the page, for example `RKT-B31C-CCF1`.
2. See what was found: `sudo rakitra-waf events show RKT-B31C-CCF1`.
3. If the request is fine, [let it through with an exception](tutorial/cli/false-positives-and-exceptions.md#let-a-normal-request-through).

If many visitors are blocked and you need time to look, stop blocking first. Attacks are still recorded:

```sh
sudo rakitra-waf app mode shop detect
```

## An attack is not blocked

| Cause | How to check | What to do |
|---|---|---|
| The application is in detect mode | `sudo rakitra-waf app list` | [Move to block](installation/first-setup.md#step-6-move-from-detect-to-block) |
| The rule only records | `sudo rakitra-waf rule list` | [`rule mode`](tutorial/cli/rules.md#rule-mode) |
| An exception covers it | `sudo rakitra-waf exception list` | Make the exception narrower, or [end it](tutorial/cli/false-positives-and-exceptions.md#exception-revoke) |
| The score stays below the threshold | `sudo rakitra-waf events show ID` | Lower the threshold, or raise the score of the rule |
| The request does not pass through Rakitra WAF | It is in the log of your application, and not in Rakitra WAF | Close the port of your application to the internet. `doctor` warns about this when it can see it |
| No rule knows this attack | There is no event at all | Add a [virtual patch](tutorial/cli/rules.md#close-a-hole-with-a-virtual-patch), and report it as [SECURITY.md](../SECURITY.md) says |

## Every visitor has the same IP

A CDN or load balancer is in front, and Rakitra WAF does not know that it may trust it. List its addresses under `client_ip.trusted_proxies`, as in [Behind a CDN or load balancer](installation/cdn.md). Until then, a rate limit or a refused IP counts for all visitors together.

## No certificate from Let's Encrypt

| Cause | What to do |
|---|---|
| The domain does not point to this server yet | Change the DNS record, and wait until `dig +short shop.example.com` shows your address |
| Port 80 is closed | Let's Encrypt visits `http://` on port 80. Open it in the firewall |
| The domain starts with `*.` | Connect a [DNS provider](tutorial/web/dns.md#connect-a-provider), or use [your own certificate](installation/first-setup.md#your-own-certificate) |
| The log says `with DNS records`, or that the credentials were refused | Test the connection under DNS Provider, Provider, and enter new credentials if needed |

After a failure, Rakitra WAF tries again after 5 minutes, and then less and less often, up to 12 hours apart. The reason is in the service log.

## Something is missing in the data

| Symptom | Cause | What to do |
|---|---|---|
| Old events are gone | They are older than the retention, or the database reached its size limit | [Data and privacy](tutorial/cli/data-and-privacy.md) |
| `doctor` says that entries were dropped | More requests came in than could be written | Record a smaller part of the normal traffic: lower `sample_percent` |
| Values are shown as `***` | They are masked, because they look like secrets | This cannot be undone for stored requests. [Change what is masked](tutorial/cli/data-and-privacy.md#data-set) |
| No countries are shown | There is no location database | [Install one](tutorial/cli/ips-and-countries.md#access-geoip) |

## A change is refused

| Message | Cause | What to do |
|---|---|---|
| `this change weakens protection` | You did not confirm it | Read what gets weaker. In the CLI, add `--accept-loosening` if you agree |
| Someone else changed the configuration first | Two people worked at the same time | Open it again, and repeat your change |
| The file `has changes that were not loaded` | Someone edited the file on the server | Run [`reload`](tutorial/cli/configuration-and-history.md#reload), then try again |
| `cannot write ...`, `so the configuration was not changed` | Normal in Docker, where the file is mounted read-only | Edit the file on the host, then run `reload` |

## Ask for help

Ask in the [Discussions on GitHub](https://github.com/rakitra-apps/rakitra-waf/discussions). For a bug, open an [issue](https://github.com/rakitra-apps/rakitra-waf/issues) with the version from `rakitra-waf --version`, what you did, what you expected, and what happened. Remove domains, IP addresses, and tokens that you do not want to make public.

If you found a security problem, do not open an issue. [SECURITY.md](../SECURITY.md) says how to report it in private. [SUPPORT.md](../SUPPORT.md) lists all places to get help.

What the program cannot do yet is under [Known limits](development/architecture.md#known-limits).

---

Previous: [Releasing](development/releasing.md) · Next: [License](license.md)
