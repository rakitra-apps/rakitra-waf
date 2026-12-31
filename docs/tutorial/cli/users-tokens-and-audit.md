# Users, tokens, and audit in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

People have a user account. Programs have a token. The audit log says what both did. The same topic for the [TUI](../tui/users-tokens-and-audit.md) and the [web panel](../web/users-tokens-and-audit.md).

## Give a colleague access

1. Make an invitation. This person may only see the application `shop`:

   ```sh
   rakitra-waf user invite sam@example.com --role viewer --app shop
   ```

2. Give the token to Sam in a way that others cannot read, such as a password manager. It works once, for 24 hours.
3. Sam opens the `/setup` page of the panel, types the token, and chooses a password. After that Sam scans the QR code with an authenticator app.

## Roles

| Role | Can do |
|---|---|
| `viewer` | See applications, rules, events, and exceptions |
| `operator` | Also change modes, judge events, manage exceptions and access lists, replay, and read the configuration |
| `admin` | Everything, including settings, users, tokens, and the audit log |

A viewer or operator can be limited to some applications. This person does not see that others exist, and does not see anything about the whole server. An admin always has all applications.

## user list

```
rakitra-waf user list [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf user list
alex@example.com  ● active  admin  Alex Doe
  applications: all
  last sign-in never, sessions: 0, recovery codes: 10
lee@example.com  ◐ waiting for a new password  viewer  Lee Park
  applications: all
  last sign-in never, sessions: 0, recovery codes: 0
```

`● active` can sign in. `◐ waiting for a new password` has an open invitation or reset.

## user invite

Makes a token with which someone creates their own account.

```
rakitra-waf user invite [OPTIONS] --role <ROLE> <EMAIL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<EMAIL>` | required | Email address of the new person. They sign in with it. |
| `--role <ROLE>` | required | What the person may do. One of `viewer` (read only), `operator` (manages events and exceptions), `admin` (everything, including configuration, users, and tokens) |
| `--app <APP>` | not set | Only this application. May be repeated. All applications when left out. |

```console
$ rakitra-waf user invite sam@example.com --role viewer --app shop
Failed: create the first admin with `rakitra-waf init` first
```

`--app` can be repeated. Without it, the person may use all applications.

The first admin is made with [`init`](getting-started.md#init). Until then:

```console
$ rakitra-waf user invite sam@example.com --role viewer --app shop
Give this token to sam@example.com, for the /setup page of the web panel:

  75918e15d896ba9f...

Can be used once, until 2026-12-31 00:43 +07:00. Do not send it over a public channel.
```

## user role

Changes the role, and which applications someone may use.

```
rakitra-waf user role [OPTIONS] <EMAIL> <ROLE>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<EMAIL>` | required | Email address of the account. |
| `<ROLE>` | required | The new role. One of `viewer` (read only), `operator` (manages events and exceptions), `admin` (everything, including configuration, users, and tokens) |
| `--app <APP>` | not set | Only this application. May be repeated. |
| `--all-apps` | off | All applications, also those that are added later. |

```console
$ rakitra-waf user role lee@example.com operator --app shop --app blog
lee@example.com is now operator for blog, shop.
```

```console
$ rakitra-waf user role lee@example.com viewer --all-apps
lee@example.com is now viewer for all applications.
```

An admin cannot be limited:

```console
$ rakitra-waf user role lee@example.com admin --app shop
Failed: an admin may always use all applications. Choose another role
```

## user reset

For someone who lost the password, or the phone and the recovery codes. It ends all sessions, and makes a token for a new password and a new authenticator app.

```
rakitra-waf user reset [OPTIONS] <EMAIL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<EMAIL>` | required | Email address of the account. |

```console
$ rakitra-waf user reset lee@example.com
Give this token to lee@example.com, for the /setup page of the web panel:

  44373030ceedeb5b...

Can be used once, until 2026-12-31 00:43 +07:00. Do not send it over a public channel.
```

## user disable

Ends all sessions and refuses new ones, for example when someone leaves. The account stays, so the audit log still makes sense.

```
rakitra-waf user disable [OPTIONS] <EMAIL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<EMAIL>` | required | Email address of the account. |

```console
$ rakitra-waf user disable lee@example.com
lee@example.com disabled.
```

## user enable

```
rakitra-waf user enable [OPTIONS] <EMAIL>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<EMAIL>` | required | Email address of the account. |

```console
$ rakitra-waf user enable lee@example.com
lee@example.com enabled.
```

## token list

```
rakitra-waf token list [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--all` | off | Include expired and revoked ones. |

```console
$ rakitra-waf token list
1  ● active  ci
  permissions   events:read
  applications  shop
  valid         until 2027-03-30 00:40 +07:00, created by alex (uid 1000), last used never
```

"last used never" after some weeks means that nobody needs the token. `--all` also shows the old ones:

```console
$ rakitra-waf token list --all
1  ○ revoked  ci
  permissions   events:read
  applications  shop
  valid         until 2027-03-30 00:40 +07:00, created by alex (uid 1000), last used never
```

## token add

Makes a token for a program. You see it once.

```
rakitra-waf token add [OPTIONS] --scope <SCOPE> --expires <EXPIRES> <NAME>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<NAME>` | required | A name that tells you which program uses the token. |
| `--scope <SCOPE>` | required | Permission, e.g. events:read. May be repeated. |
| `--app <APP>` | not set | Only this application. May be repeated. All applications when left out. |
| `--expires <EXPIRES>` | required | How long it lasts, e.g. 90d. |

```console
$ rakitra-waf token add ci --scope events:read --app shop --expires 90d
Save this token now, it will not be shown again:

  rkt_676325a47a7c...

1  ● active  ci
  permissions   events:read
  applications  shop
  valid         until 2027-03-30 00:40 +07:00, created by alex (uid 1000), last used never
```

Several permissions, and all applications:

```sh
rakitra-waf token add deploy --scope apps:read --scope apps:mode --expires 30d
```

[Permissions](../../api/README.md#permissions) explains each of them. A token cannot manage users or tokens. A permission that does not exist gives the full list:

```console
$ rakitra-waf token add bad --scope accounts:write --expires 90d
Failed: unknown permission "accounts:write". Choose from apps:read, apps:mode, rules:read, access:read, access:write, events:read, events:write, exceptions:read, exceptions:write, replay, config:read, config:write, doctor:read, audit:read, advisor:ask, advisor:chat, backup:write, update:write, dns:read, dns:write
```

The [HTTP API](../../api/README.md) and the CLI on [another computer](getting-started.md#in-a-script) both take the token.

## token revoke

Ends a token now. Programs that use it get an error right away.

```
rakitra-waf token revoke [OPTIONS] <ID>
```

| Argument or option | Default | Meaning |
|---|---|---|
| `<ID>` | required | Number of the token, from `token list` |

```console
$ rakitra-waf token revoke 1
Token 1 revoked.
```

To replace a token without a break, make the new one first, change the program, and then revoke the old one.

## audit

Shows who changed what. Attempts that were refused are in it too.

```
rakitra-waf audit [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--actor <ACTOR>` | not set | Only changes by this person, token, or local user, e.g. `alex@example.com` |
| `--action <ACTION>` | not set | Start of the action name, e.g. config or user.invite. |
| `--since <SINCE>` | not set | Time range, e.g. 12h or 7d. |
| `--limit <LIMIT>` | `50` | Largest number of entries to show. |
| `--export <EXPORT>` | not set | Save all matching entries as JSON Lines to a new file, or - for stdout. |

```console
$ rakitra-waf audit --limit 5
2026-12-30 00:40 +07:00  ✓ succeeded  token.revoke  token 1
  by alex (uid 1000) via cli from local
2026-12-30 00:40 +07:00  ✕ refused  token.create  bad (accounts:write)
  by alex (uid 1000) via cli from local: invalid
2026-12-30 00:40 +07:00  ✓ succeeded  token.create  ci (events:read) for shop
  by alex (uid 1000) via cli from local
2026-12-30 00:40 +07:00  ✓ succeeded  incident.report  INC-F8DF-C00C-F21D
  by alex (uid 1000) via cli from local: md
2026-12-30 00:40 +07:00  ✓ succeeded  incident.report  INC-F8DF-C00C-F21D
  by alex (uid 1000) via cli from local: pdf
```

The first line of an entry has the time, the result, the action, and what it was done to. The second line says who did it, with which interface, and from where. `uid 1000` is a user of this server who used the socket.

`--action` takes the start of the name of an action:

```sh
rakitra-waf audit --action config --since 7d
rakitra-waf audit --action user.invite
rakitra-waf audit --actor alex@example.com
```

| Start | Actions |
|---|---|
| `app` | `app.add`, `app.change`, `app.mode`, `app.check`, `app.unlock`, `app.remove` |
| `rule` | `rule.add`, `rule.change`, `rule.remove` |
| `access`, `geoip` | `access.add`, `access.remove`, `geoip.install` |
| `event`, `exception`, `incident` | `event.judge`, `event.export`, `exception.add`, `exception.extend`, `exception.revoke`, `incident.report` |
| `schema` | `schema.approve` |
| `config` | `config.apply`, `config.reload`, `config.rollback` |
| `user`, `token` | `user.invite`, `user.enroll`, `user.role`, `user.password`, `user.reset`, `user.disable`, `user.enable`, `token.create`, `token.revoke` |
| `backup`, `update` | `backup.create`, `backup.download`, `backup.settings`, `backup.restore`, `backup.cancel`, `backup.remove`, `update.check`, `update.stage`, `update.cancel`, `update.installed` |
| `data`, `metrics`, `notifications`, `syslog`, `integrations` | `data.change`, `metrics.change`, `notifications.change`, `syslog.change`, `integrations.test` |
| `patch` | `patch.check`, and the changes of virtual patches from a feed |
| `advisor` | `advisor.change`, `advisor.test`, `advisor.ask`, `advisor.chat` |
| `audit` | `audit.export` |

Save the entries to a file, one per line as JSON:

```console
$ rakitra-waf audit --since 7d --export audit.jsonl
✓ Entries written: 35, to audit.jsonl
```

Nobody can edit the audit log, also not an admin. It is kept for 365 days, or as long as [`data set --audit-days`](data-and-privacy.md#data-set) says.

---

Previous: [AI Advisor and AI chat in the CLI](ai-advisor-and-chat.md) · Next: [Notifications, metrics, and syslog in the CLI](notifications-metrics-and-syslog.md)
