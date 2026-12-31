# Notifications, metrics, and syslog in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

Get a message on your phone when something is wrong, let Prometheus read numbers, or send every event to a log server. The same topic for the [CLI](../cli/notifications-metrics-and-syslog.md) and the [web panel](../web/notifications-metrics-and-syslog.md).

## Notifications

Press `7`, then Tab twice.

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users   API tokens  [Notifications]  AI Advisor   Data and privacy   Configuration   Audit log
 Get a message when something needs you. Everything is off until you turn it on.

   SEND TO         WHERE                                  STATUS
 > Telegram                                               ○ Off
   Discord                                                ○ Off
   Another program                                        ○ Off
   Log server                                             ○ Off

 You get a message when: an attack is going on, an application is down, a certificate needs you, every blocked
 request. Between two about the same thing: 30 min.

 ─ Latest messages ────────────────────────────────────────────────────────────────────────────────────────────────
 30/12 00:43  4 requests blocked in shop, the last one RKT-1DCC-C6EE POST /login from 203.0.113.77

 [Enter] set up  [u] send a test  [w] when  [d] turn off  [Tab] switch tab  [?] help
```

The list has four targets. STATUS says `○ Off`, `● On, nothing sent yet`, `● On, last sent` with a time, or `✕` with an error. For the log server you see how many messages were sent, are waiting, and were lost. Below are the latest messages.

| Key | What it does |
|---|---|
| Enter | Sets up the selected target |
| `u` | Sends a test to it |
| `w` | [Chooses when you get a message](#choose-when-you-get-a-message) |
| `d` | Turns the target off |

### Telegram

1. In Telegram, talk to `@BotFather`, send `/newbot`, and follow the questions. You get a token.
2. Make a group with the bot, or send the bot a message.
3. In the TUI, select Telegram and press Enter.

   ```text
   ┌ Telegram ────────────────────────────────────────────────────────────────┐
   │ Talk to @BotFather in Telegram to make a bot. It gives you the token.    │
   │                                                                          │
   │ > Chat                                                                   │
   │   Bot token                                                              │
   │                                                                          │
   │ The number of the chat, or the @name of a channel.                       │
   │                                                                          │
   └──────────────────────────────────────────────────────────────────────────┘
   [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
   ```

4. In Chat, type the number of the chat, or the `@name` of a channel. [Integrations](../../configuration/integrations.md) tells how to find the number.
5. In Bot token, paste the token. Press Enter twice.
6. Press `u`. A test message arrives.

### Discord

In Discord, open Server Settings, Integrations, Webhooks, and copy the address of a webhook. Select Discord in the TUI, press Enter, paste the address, and press Enter twice. Press `u` to test it.

### Another program

Your own script or another tool can receive messages too. It must accept JSON over POST.

```text
┌ Another program ─────────────────────────────────────────────────────────┐
│ For your own script or another tool. It must accept JSON over POST.      │
│                                                                          │
│ > Address                                                                │
│                                                                          │
│ Can only be left empty if it was filled in before. It is never shown     │
│ again.                                                                   │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

[Integrations](../../configuration/integrations.md) shows the JSON.

The address and the token are never shown again. When you open a form later, leave the field empty to keep the value.

### Choose when you get a message

Press `w`.

```text
┌ When do you want a message? ─────────────────────────────────────────────┐
│ > An attack is going on    < Yes >                                       │
│   An application is down   < Yes >                                       │
│   A certificate needs you  < Yes >                                       │
│   Every blocked request    < Yes >                                       │
│   Wait in between          30 minutes                                    │
│                                                                          │
│ At least 50 blocked requests in a minute, and 5 times more than usual.   │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | You get a message when |
|---|---|
| An attack is going on | At least 50 requests are blocked in a minute, and 5 times more than usual |
| An application is down | Your application does not answer, and again when it is back |
| A certificate needs you | It ends within 14 days, or a new one could not be requested |
| Every blocked request | This can be a lot. The messages contain the IP of the visitor |
| Wait in between | The time before another message about the same thing |

## Log server

A log server, or SIEM, collects the logs of many systems, such as Splunk, Wazuh, or Graylog. On the screen Notifications, select `Log server` and press Enter.

```text
┌ Log server (SIEM) ───────────────────────────────────────────────────────┐
│ Sends every event, and who did what, to a program such as Splunk,        │
│ Wazuh, or Graylog. Passwords and tokens are masked, but the IPs of       │
│ visitors are included.                                                   │
│                                                                          │
│ > Address                                                                │
│   Connection  < Encrypted (TLS) >                                        │
│   Format      < JSON >                                                   │
│   CA file                                                                │
│                                                                          │
│ The name or IP, a colon, and the port, e.g. siem.example.com:6514.       │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Address | The name or IP, a colon, and the port, such as `siem.example.com:6514` |
| Connection | Encrypted (TLS), TCP, or UDP. With TCP and UDP, others on the network can read along |
| Format | JSON or CEF. Choose what your log server expects |
| CA file | Your own certificate authority: a PEM file on the server. Empty for a public one |

Every event and every entry of the audit log is sent. Passwords and tokens are masked, but the IPs of visitors are included. Press `u` to send a test, and `d` to stop.

## Monitoring

Press `5`, then Tab twice.

```text
─ Server ───────────────────────────────────────────────────────────────────────────────────────────────────────────
  Security check   Servers  [Monitoring]  Backup   Updates
 Do you use Prometheus or Grafana? Let them read how busy this server is, how much it blocks, and if your
 applications answer.

 ○ This is off
 Nothing is shared. Press e to turn it on. Only totals are shared, for example the number of requests per
 application, and nothing about single visitors or what they sent.

 [e] turn on or change  [d] turn off  [Tab] switch tab  [?] help
```

Press `e` to turn it on:

```text
┌ Share the numbers ───────────────────────────────────────────────────────┐
│ > Address  127.0.0.1:9100                                                │
│   Token    < No token >                                                  │
│                                                                          │
│ IP of this server and a port. 127.0.0.1 means only programs on this      │
│ server.                                                                  │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Address | IP of this server and a port. `127.0.0.1` means only programs on this server |
| Token | No token, Make a new one, or Keep the one it has. A token is needed when other computers can reach the address |

Example: Prometheus runs on this server.

1. Leave `127.0.0.1:9100` and `No token`. Press Enter twice.
2. The screen shows the address, `http://127.0.0.1:9100/metrics`.
3. Add it to `prometheus.yml`, and restart Prometheus:

   ```yaml
   scrape_configs:
     - job_name: rakitra-waf
       static_configs:
         - targets: ["127.0.0.1:9100"]
   ```

If you make a token, it is shown once. The connection is not encrypted, so do not use it over the internet. Press `d` to turn monitoring off. [Metrics](../../configuration/integrations.md) lists every number.

---

Previous: [Users, tokens, and audit in the TUI](users-tokens-and-audit.md) · Next: [DNS in the TUI](dns.md)
