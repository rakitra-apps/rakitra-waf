# Notifications, metrics, and syslog in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

Get a message when something needs you, let Prometheus read numbers, or send every event to a log server. Only admins can set this up. The same topic for the [CLI](../cli/notifications-metrics-and-syslog.md) and the [TUI](../tui/notifications-metrics-and-syslog.md).

## Notifications

Choose Settings, Notifications. Everything is off until you turn it on. You can use more than one place at the same time.

### Telegram

1. In Telegram, send `/newbot` to `@BotFather`. It gives you a token.
2. Add the new bot to your group or channel, or send it a message yourself.
3. In the panel, turn on Telegram. Paste the token in `Bot token`. In Chat, type the number of the chat, or the `@name` of a channel. [Integrations](../../configuration/integrations.md) tells how to find the number.
4. Choose `Review and save`, and then `Apply`.
5. Choose `Send a test message`. The page says `✓ Works.` or what went wrong.

### Discord

In Discord, open Server Settings, Integrations, Webhooks, and copy the address of a webhook. Turn on Discord in the panel, paste it in `Webhook address`, save, and send a test message.

### Another program

This is for your own script or another tool. It must accept JSON over POST. Turn it on, type the Address, save, and send a test message. [Integrations](../../configuration/integrations.md) shows the JSON.

Tokens and addresses are stored on the server and never shown again. Leave the field empty to keep the current one.

### When do you want a message?

| Setting | You get a message when |
|---|---|
| An attack seems to be going on | At least 50 requests are blocked in a minute, and 5 times more than usual |
| An application stops answering | Your application is down, and again when it is back |
| A certificate needs attention | It ends within 14 days, or a new one could not be requested |
| Every blocked request | This can be a lot. The messages contain the IP of the visitor |
| Wait between messages about the same thing | So that one problem does not fill your phone |

The bell at the top of the panel shows these messages too, also when no place is turned on.

## Log server

`Do you collect logs in one place?` is on the same page. Turn on `Log server (SIEM)` to send every event, and who did what in the panel, to a program such as Splunk, Wazuh, or Graylog. Passwords and tokens are masked, but the IPs of visitors are included.

| Field | Meaning |
|---|---|
| Address of the log server | The name or IP, a colon, and the port, such as `siem.example.com:6514` |
| Connection | `Encrypted (TLS)`, TCP, or UDP. Use TCP and UDP only on a private network. With UDP, messages can also get lost without a notice |
| Format | Most programs read JSON. Choose CEF if yours asks for it, for example ArcSight |
| Your own certificate authority (optional) | Path of a PEM file on this server. Leave it empty if the certificate comes from a public authority |

Choose `Review and save`, and then `Send a test message`. The page shows `✓ Connected`, how many messages were sent, and how many are waiting. If the log server was away too long, it also says how many were lost.

## Monitoring

Choose Server, Monitoring. Prometheus or Grafana can read how busy this server is, how much it blocks, and if your applications answer. Only totals are shared, and nothing about single visitors or what they sent.

1. Turn on `Share the numbers`.
2. `Where does your monitoring program run?`

   | Choice | Meaning |
   |---|---|
   | On this server | Other computers cannot read the numbers. This is the safest |
   | On another computer | It needs a token. The connection is not encrypted, so use a private network. Fill in `IP of this server to use` |

3. Leave Port at 9100, unless another program uses it.
4. With `Ask for a token`, the program needs a token. This is also useful when other people can sign in to this server.
5. Choose `Review and save`, and then `Apply`. If there is a token, it is shown only once. Save it in a file that your monitoring program can read.
6. Under `Connect Prometheus`, copy the example into `prometheus.yml`, and restart Prometheus.

`Replace the token` makes a new one, and the current one stops working. Do this when others may have seen it. `Monitoring cannot start` tells why the address cannot be opened, for example because another program uses the port.

---

Previous: [Users, tokens, and audit in the web panel](users-tokens-and-audit.md) · Next: [DNS in the web panel](dns.md)
