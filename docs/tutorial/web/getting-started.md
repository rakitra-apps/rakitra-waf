# Getting started with the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

The panel runs in your browser. The same topic for the [CLI](../cli/getting-started.md) and the [TUI](../tui/getting-started.md).

## Open the panel

The panel listens on port 9180 of the server itself, so only the server can open it. You can [open it on your own domain](../../installation/first-setup.md#on-your-own-domain), or make an SSH tunnel from your own computer:

```sh
ssh -L 9180:127.0.0.1:9180 alex@waf.example.com
```

Leave that terminal open, and go to `http://localhost:9180` in your browser. Traffic goes through the encrypted SSH connection.

To open the panel without a tunnel, an admin turns on [remote access](#open-the-panel-for-other-computers).

## Create the first account

You need an authenticator app on your phone, such as Google Authenticator, Aegis, or the one in your password manager.

1. Ask for a token on the server. It works once:

   ```sh
   sudo rakitra-waf init --web
   ```

2. In the browser, go to `/setup`, for example `http://localhost:9180/setup`.
3. **Start with your token.** Paste it in `Setup token` and choose `Continue`.
4. **Tell us who you are.** Fill in Name, Email, Password, and Repeat password. The page shows whether the password is good: 12 characters or more, 6 different characters or more, and both the same. A few random words are strong and easy to remember. Choose `Continue`.
5. **Connect your phone.** Open your authenticator app, add an account, and scan the QR code. If you cannot scan it, open `Cannot scan it?` and type the key into the app. On a phone, `Open in my authenticator app` does it for you. Type the 6 digits that the app shows, and choose `Create account`.
6. **Save your recovery codes.** Each code works once in place of your phone. You will not see them again. Use `Copy all` or `Download`, and store them in a password manager. Tick `I have saved them` and choose `Open the panel`.

If someone invited you, open the address that you received, and paste your code in `Invitation token`. The other steps are the same. Your admin already chose your email address and role.

## Open the panel for other computers

An admin does this once, through the tunnel. Later, everybody opens the panel at its own address.

1. Choose Server, Remote access, and turn on `Allow other computers`.
2. Fill in `Domains of this panel`, such as `waf.example.com`. It has to point to this server, and must not be a domain of an application.
3. Fill in `Who may connect`: the addresses of your office or VPN, such as `203.0.113.0/24`. Include your own.
4. Is [a CDN or proxy in front](../../installation/cdn.md), such as Cloudflare? Paste its addresses in `Trusted proxies`, and fill in `Header with the visitor's address`. Otherwise leave it empty.
5. Choose the certificate. `Automatic (Let's Encrypt)` is free and renewed for you, and needs port 80 to be open to the internet. You can also upload a certificate, or name files on the server. Later, `Keep the present certificate` changes nothing.
6. Choose `Review and save`. You see the lines that change, and have to agree when more people can reach the panel.
7. Go to `https://waf.example.com`. Leave `IP and port to listen on` empty for this. With another port, first restart the service, and open that port in the firewall.

The page then shows whether the certificate is there and how long it is valid. To close the panel again, turn `Allow other computers` off. If you came in through that address, you can no longer use it.

### In a VPN

If the server is in a VPN, you can open the panel by IP, without a domain or a certificate.

1. Choose Server, Remote access, and turn on `Open in the VPN`.
2. Fill in `Address of this server in the VPN`. The page lists the private addresses that it found.
3. Fill in `Devices in the VPN that may connect`: single devices such as `10.8.0.2`, or the whole VPN such as `10.8.0.0/24`.
4. Choose `Review and save`, and open `http://10.8.0.1:9180` with the VPN turned on.

## Sign in

1. Fill in `Work email` and `Password`, and choose `Sign in`.
2. Type the 6 digits from your authenticator app, and choose `Verify`.

Without your phone, choose `Lost your phone? Use a recovery code` and type one of the codes that you saved. `Use an authenticator code` goes back, and `Start over` begins again with the email address. If you have no codes left, ask another admin to [reset your sign-in](users-tokens-and-audit.md#someone-lost-a-password-or-phone).

After several wrong attempts you have to wait before you can try again. A session ends after 12 hours, or after 1 hour without use.

## Find your way

The menu on the left has the sections, and the tabs at the top of a page belong to the section that you are in. You only see what your role allows.

| Section | Pages |
|---|---|
| Home | How everything is going |
| Live traffic | [Each request while it happens](live-traffic.md). Only when an admin turned it on |
| AI chat | [Ask in your own words](ai-advisor-and-chat.md#ai-chat) |
| Applications | [Your websites and APIs](applications.md) |
| Activity | [Events](events.md), [Incidents](incidents.md), [Blocked by mistake?](false-positives-and-exceptions.md), [Exceptions](false-positives-and-exceptions.md#exceptions), [Statistics](statistics.md) |
| Protection | [Rules](rules.md), [IPs and countries](ips-and-countries.md), [API protection](api-protection.md), [Ready to block?](replay-and-readiness.md), [Try a change](replay-and-readiness.md#try-a-change), [Rule packages](rule-packages-and-feeds.md) |
| Server | [Security check](security-check-and-cluster.md), [Servers](security-check-and-cluster.md#servers), [Monitoring](notifications-metrics-and-syslog.md#monitoring), [Backup](backup-and-restore.md), [Updates](updates.md) |
| Settings | [My account](#my-account), [Language and time](#language-and-time), [Users](users-tokens-and-audit.md), [API tokens](users-tokens-and-audit.md#api-tokens), [Notifications](notifications-metrics-and-syslog.md), [AI Advisor](ai-advisor-and-chat.md), [Data and privacy](data-and-privacy.md), [Configuration](configuration-and-history.md), [Audit log](users-tokens-and-audit.md#audit-log) |

The bar at the top has these buttons:

| Button | What it does |
|---|---|
| `Make the menu small`, `Show the whole menu` | Shows only the icons of the menu, or the names too. On a phone, `Open menu` shows the menu |
| Bell | The latest notifications, such as an attack or a certificate that ends soon. The number tells how many are new |
| Theme | Changes between `Follow system`, `Light`, and `Dark` |
| Your name and role | Who is signed in |
| `Sign out` | Ends your session in this browser |

The version of Rakitra WAF is at the bottom of the menu.

If a page says `Your role does not have access to this page` or `Your account is only for some applications`, ask an admin to change your access.

## The home page

`Time range` changes the period of all numbers on the page.

| Part | What it tells you |
|---|---|
| `+ Application` | Starts the [wizard](applications.md#add-an-application) for a new application. Only for admins |
| First line | `Everything is protected`, or what is wrong, such as `Applications in detect only: 1`. Below it are the number of applications, how long the service runs, and its version |
| What should I do first? | Asks the [AI Advisor](ai-advisor-and-chat.md), when it is on |
| Latest attacks | The newest events of the last 24 hours. `View all` opens [Events](events.md) |
| To do | What needs you now. The button at the end of a line takes you there |
| Traffic | Requests, Visitors, and Unique IPs. Visitors and Unique IPs are estimates |
| Protection | Blocked, Flagged, and Attacking IPs |
| Health | 4xx errors, 5xx errors, and Added delay. Added delay is the time that the inspection adds to 99 of 100 requests |
| Where traffic comes from | A map. `Access` colors it by all requests, and `Blocked` by blocked requests. Select a country to see its attacks. The map needs a [location database](ips-and-countries.md#install-a-location-database) |
| Right now | Requests per second in the last minute |
| Traffic chart | Requests, blocked requests, and errors over time. `View as a table` shows the numbers |
| Top attacks | The kinds of attacks that were seen most. Select one to see its events |
| Response status | How often your application answered with 200, 404, 500, and so on |
| Popular pages, Referring sites | Pages that are opened most, and websites that visitors came from |
| Browsers and clients, Operating systems | What visitors use |
| Applications | A table with the status, requests per second (RPS), blocked requests in 24 hours, and whether the application answers (Upstream) |

The list `To do` can have these lines:

| Line | Button |
|---|---|
| `✕ Upstream for shop is not responding` | `Check` opens the application |
| `⚠ Certificate for shop has expired` | `Renew` opens its HTTPS settings |
| `⚑ Possibly blocked by mistake: 1` | `Review` opens [Blocked by mistake?](false-positives-and-exceptions.md) |
| `✓ Rules ready to block: 3` | `View` opens [Ready to block?](replay-and-readiness.md) |

`Server disconnected` means that your browser cannot reach the service at this moment. Check your SSH tunnel first.

## How a change is confirmed

Every change of the settings goes through a review window. Try it with an application:

1. Change something and choose `Review changes`.
2. Read the lines. `+` is new and `-` disappears.
3. Choose `Preview impact` if you want to know what the change would have done to requests of the last 24 hours. It says how many would be newly blocked, and how many would get through.
4. If the window says `Protection is being weakened`, tick `I accept this weaker protection`.
5. Choose `Apply`. The change works right away. `Cancel` closes the window and changes nothing.

To delete something important, you type its name first. You can go back to an earlier version later in [Configuration](configuration-and-history.md).

## My account

Settings, My account shows your name, email address, role, and the applications that you may see.

To change your password, fill in `Current password`, `New password`, and `Repeat new password`, and choose `Change password`. You stay signed in here, and you are signed out everywhere else.

`Recovery codes` says how many codes you still have. If they are almost used up, ask another admin to reset your sign-in. You then choose a new password and get new codes.

## Language and time

Settings, Language and time is only for you, in this browser.

| Setting | Meaning |
|---|---|
| Language of the panel | English, Indonesian, Chinese, Russian, or Hindi, for menus, buttons, and explanations. Names, notes, and words such as SQL injection stay as they are |
| Language of reports | For [incident reports](incidents.md#make-a-report) that you download. It can be another language, because others read them |
| Time zone | The panel and your reports show times in this zone. `Same as this computer` follows your computer |

The CLI, the TUI, the log, and this documentation are always in English. The answers of the AI Advisor are too. The AI chat answers in the language of your question.

---

Previous: [Web panel tutorial](README.md) · Next: [Applications in the web panel](applications.md)
