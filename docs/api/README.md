# HTTP API

[Rakitra WAF documentation](../README.md)

Everything that the CLI, the TUI, and the web panel can do goes through one HTTP API with JSON. You can use the same API from your own scripts, for example to add an address to the deny list when another system detects an attack.

## Your first call

You need two things: the address of the panel, and a token.

1. On the server, make a token that may read events and applications for 90 days:

   ```console
   $ rakitra-waf token add ci --scope events:read --scope apps:read --expires 90d
   ```

   The command prints the token once. It starts with `rkt_`. Store it in a password manager or the secret store of your automation.

2. Put the address and the token in two variables. All examples in these pages use them.

   ```sh
   export WAF=http://127.0.0.1:9180
   export TOKEN=rkt_YOUR_TOKEN
   ```

3. Ask for the applications:

   ```sh
   curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/apps"
   ```

   The answer is a list of applications with their mode, upstreams, and number of blocked requests.

The examples need `curl` 7.82 or newer, because they use `--json`. Some also use `jq`.

## Addresses

All paths start with `/api/v1`. There are three ways to reach the API.

| From | Address | How you sign in |
|---|---|---|
| The server itself, over the Unix socket | `/run/rakitra-waf/admin.sock` | No token. Your Linux user must be allowed to open the socket, which means `root` after a package install. You have the rights of an admin |
| The server itself, over HTTP | `http://127.0.0.1:9180` | Token or session cookie |
| Another computer, over HTTPS | The address in [`admin.remote`](../configuration/server.md#remote-access), e.g. `https://waf.example.com` | Token or session cookie |

Over the Unix socket, `curl` needs a host name that is not used for anything:

```sh
sudo curl --unix-socket /run/rakitra-waf/admin.sock http://localhost/api/v1/apps
```

The API only answers when the `Host` of the request is one that it knows. For the local address that is `127.0.0.1` or `localhost`, and for remote access it is a name in `admin.remote.names`. Other names get status `421`.

## Tokens and sessions

A program sends its token in the `Authorization` header:

```
Authorization: Bearer rkt_YOUR_TOKEN
```

A token lasts 1 to 365 days. It has only the permissions you give it, and you can limit it to some applications. See [Users, tokens, and audit log](../tutorial/cli/users-tokens-and-audit.md#token-add).

The web panel uses a session cookie instead, named `rakitra_waf_session`. A session ends after 12 hours, or after 1 hour without use. Calls with a cookie that change something must also send an `Origin` header that matches the address, or they get status `403`. [Sign-in](auth.md) describes how to open a session.

## Permissions

Every operation names the permission it needs. A user gets permissions from their role. A token gets exactly the ones you choose.

| Permission | Lowest role | What it allows |
|---|---|---|
| `apps:read` | viewer | See applications and their state |
| `rules:read` | viewer | See the list of rules |
| `events:read` | viewer | See events, incidents, statistics, and metrics |
| `exceptions:read` | viewer | See exceptions |
| `apps:mode` | operator | Change the mode of an application, and release a lock |
| `access:read` | operator | See the deny and allow lists |
| `access:write` | operator | Change the deny and allow lists |
| `events:write` | operator | Mark events as attacks or mistakes |
| `exceptions:write` | operator | Add, extend, and revoke exceptions |
| `replay` | operator | Try settings on recorded requests |
| `config:read` | operator | See the configuration and its history |
| `doctor:read` | operator | Run the security check |
| `advisor:ask` | operator | Ask the AI Advisor |
| `advisor:chat` | operator | Use the AI chat |
| `config:write` | admin | Change applications, rules, and settings |
| `dns:read` | admin | See the DNS records at the provider |
| `dns:write` | admin | Change DNS records |
| `audit:read` | admin | Read the audit log |
| `backup:write` | admin | Make, download, and restore backups |
| `update:write` | admin | Look for and prepare updates |
| `accounts:write` | admin | Manage users and tokens. A token can never have it |
| `traffic:share` | admin | Make and withdraw links to the live traffic. A token can never have it |

When a token is limited to some applications, it only sees those. Operations that concern the whole server are refused for it.

## Plans and dry runs

Operations that change the configuration answer with a plan. It shows the change before you make it.

1. Send the change with `"dry_run": true`. Nothing happens, and you get the plan.
2. Read `diff`, `loosened`, and `warnings`.
3. Send the same body again without `dry_run`.

| Field | Type | Meaning |
|---|---|---|
| `applied` | true or false | Whether the change was made. It is `false` for a dry run |
| `version` | number | Number of the new version in the [history](configuration.md). `null` for a dry run |
| `diff` | text | The lines of the configuration that change |
| `loosened` | list of texts | What becomes weaker, for example `application shop: threshold 4 becomes 6` |
| `warnings` | list of texts | Things to know before you continue |

When `loosened` is not empty, the real call is refused with status `409` until you add `"accept_loosening": true`. This keeps a script from turning protection down by accident.

Some objects have a `revision`. Send back the one you read, and the server refuses your change when someone else changed the same object in the meantime.

## Errors

An error has a status code and one field with a sentence:

```json
{"error": "there is no application \"none\""}
```

| Status | Meaning | What to do |
|---|---|---|
| `400` | The body is not JSON | Check quotes and commas |
| `401` | No valid token or session | Sign in again, or check that the token has not expired |
| `403` | The permission is missing, or the `Origin` header of a cookie call is wrong | Use a token with the permission named in the error |
| `404` | There is no such item, or you may not see it | Check the name or ID |
| `405` | The path exists, but not with this method | Changes always use `POST`, also for removing |
| `409` | The change weakens protection, or a change of DNS has warnings | Read `error`, then send `"accept_loosening": true`, or `"accept_warnings": true` for DNS, if that is what you want |
| `415` | The `Content-Type` header is missing or wrong | Send `application/json`, or use `--json` |
| `421` | The `Host` is not known | Use an address from `admin.listen` or `admin.remote.names` |
| `422` | A value is not valid, or the action is not possible now | `error` names the value |
| `429` | Too many attempts, exports, or questions | Wait, then try again |
| `503` | A part of the server is not ready | Try again, and look in the log of the service |

Errors `400`, `415`, and a `422` about the shape of the body are plain text, because the server could not read the request.

## Times and names

- Times in answers are milliseconds since 1 January 1970, in UTC. `1798566044570` is 29 December 2026, 17:40:44. In a shell, divide by 1000: `date -d @1798566044`.
- Durations in requests are whole hours or days, named in the field, such as `expires_hours`.
- `null` means that a value is not known or not set.

## OpenAPI document

The server describes its API in OpenAPI 3.1. You can load it in tools such as Postman, or generate a client from it. No sign-in is needed.

```sh
curl "$WAF/api/v1/openapi.json" -o openapi.json
```

The same file is in the repository: [web/openapi.json](../../web/openapi.json).

## All operations

- [Sign-in](auth.md): first account, invitations, sessions, and your own password
- [Users and tokens](users-and-tokens.md)
- [Applications](apps.md): settings, mode, locks, and connection tests
- [Rules](rules.md): rules, rule sets, feeds, and trying a rule
- [IPs and countries](access.md)
- [Events](events.md)
- [Incidents](incidents.md)
- [False positives and exceptions](exceptions.md)
- [Statistics and metrics](statistics.md)
- [Live traffic](live-traffic.md)
- [Replay and readiness](replay-and-readiness.md)
- [API schemas](api-schema.md)
- [AI Advisor and AI chat](advisor-and-chat.md)
- [Integrations](integrations.md): metrics endpoint, notifications, and syslog
- [Data and audit log](data-and-audit.md)
- [Backups](backups.md)
- [Updates](updates.md)
- [Configuration](configuration.md): reload, apply, history, and rollback
- [Server](server.md): health, version, security check, and cluster
- [DNS](dns.md): records at a DNS provider

---

Previous: [Plugins and eBPF](../configuration/plugins-and-ebpf.md) · Next: [API: sign-in](auth.md)
