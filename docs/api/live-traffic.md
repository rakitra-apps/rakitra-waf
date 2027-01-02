# API: live traffic

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

Requests while they happen, and links with which someone without an account can watch. Off until [`live_traffic`](../configuration/server.md#live_traffic) is turned on. See [Live traffic](../tutorial/web/live-traffic.md) for what it does.

## Get the last requests

At most 50 requests, the oldest first. To follow them, ask again each second with `next` of the last answer as `after`.

```
GET /api/v1/traffic
```

Permission: `events:read`.

| Parameter | Where | Type | Needed | Meaning |
|---|---|---|---|---|
| `app` | query | text | no | Only this application. |
| `after` | query | number | no | Only requests after this one: `next` of the last answer. |

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/traffic?app=shop&after=41"
```

Example answer:

```json
{
  "enabled": true,
  "next": 42,
  "total": 1280,
  "flagged": 3,
  "blocked": 12,
  "requests": [
    {
      "number": 42,
      "time": 1798566496778,
      "app": "shop",
      "method": "GET",
      "path": "/files/../../etc/passwd",
      "status": 403,
      "milliseconds": 1,
      "client": "203.0.113.9",
      "country": "ID",
      "browser": "curl",
      "system": "Other",
      "action": "blocked",
      "attack": true,
      "category": "path_traversal",
      "rules": [{"id": "traversal-001", "name": "Path traversal"}],
      "score": 5,
      "threshold": 5,
      "event": "RKT-6821-082E"
    }
  ]
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `enabled` | true or false | When it is off, there are no requests. |
| `next` | number | Send it as `after` to only get what is new. |
| `total` | number | All requests since it was turned on. Under heavy traffic, only some of them are in `requests`. |
| `flagged`, `blocked` | number | Those of `total` that were let through although something was found, and those that were refused. |
| `requests[].number` | number | Increases with each request. |
| `requests[].path` | text | Without the query. What looks like a secret is masked. |
| `requests[].status` | number | Absent when the visitor left before the answer. |
| `requests[].milliseconds` | number | From the request to the end of the answer. Absent for WebSocket. |
| `requests[].action` | text | `passed`, `flagged` or `blocked`. |
| `requests[].attack` | true or false | Whether an attack was recognized. Otherwise it was, for example, a rate limit. |
| `requests[].category` | text | Kind of what was found, as in the [statistics](statistics.md#get-statistics). |
| `requests[].rules` | list of objects | Rules that matched. `name` is absent when the rule does not exist anymore. |
| `requests[].score`, `requests[].threshold` | number | The score, and from which score a request is blocked. |
| `requests[].event` | text | The [event](events.md#get-one-event) with everything that is known. |

Errors: `401` without a valid token or session, `403` without the permission.

## Get the settings

```
GET /api/v1/traffic/settings
```

Permission: `config:read`.

```json
{"enabled": true, "sharing": true, "max_links": 1}
```

## Change the settings

```
POST /api/v1/traffic/settings
```

Permission: `config:write`. The answer is a [plan](README.md#plans-and-dry-runs).

| Field | Type | Needed | Meaning |
|---|---|---|---|
| `settings` | object | yes | All three values, as in the answer above. |
| `dry_run` | true or false | no | Only show what would change. |
| `accept_loosening` | true or false | no | As in every [plan](README.md#plans-and-dry-runs). |

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/traffic/settings" \
  --json '{"settings": {"enabled": true, "sharing": false, "max_links": 1}, "dry_run": true}'
```

## Links

Permission: `traffic:share`. Only admins have it, and a token can never have it. Use a session, or the Unix socket on the server.

| Operation | What it does |
|---|---|
| `GET /api/v1/shares` | Lists the links, the settings, and the addresses where others can open the panel |
| `POST /api/v1/shares` | Makes a link |
| `POST /api/v1/shares/{id}/release` | Lets the next device use the link, in place of the present one |
| `POST /api/v1/shares/{id}/revoke` | Withdraws the link for good |

To make a link:

| Field | Type | Needed | Meaning |
|---|---|---|---|
| `hours` | number | yes | How long it works, 1 to 168. |
| `code` | text | yes | Code from the authenticator app of the admin. Recovery codes are not accepted. |
| `apps` | list of texts | no | All applications when empty. |
| `addresses` | text | no | How visitors are shown: `hidden`, `masked` (the default) or `full`. |
| `email` | text | no | Whose code it is. Only needed over the Unix socket. |

```sh
sudo curl --unix-socket /run/rakitra-waf/admin.sock http://localhost/api/v1/shares \
  --json '{"hours": 24, "code": "492817", "email": "alex@example.com"}'
```

Example answer:

```json
{
  "path": "/live#rws_...",
  "urls": ["https://waf.example.com"],
  "share": {
    "id": "k3v9",
    "creator": "alex@example.com",
    "apps": [],
    "addresses": "masked",
    "hours": 24,
    "created": 1798566496778,
    "expires": 1798652896778,
    "state": "active",
    "device": null
  }
}
```

`path` has the secret and is only in this answer. `state` is `active`, `expired`, or `stopped` when the creator is not an active admin anymore.

Errors: `401` without a valid session, `403` without the permission, `422` when the code is wrong or was used before, sharing is off, or there are already `max_links` links, `429` after too many wrong codes.

## What the page of a link uses

These three need no account. The secret of the link goes into the body, so that it is in no log.

| Operation | Body | What it does |
|---|---|---|
| `POST /api/v1/share/claim` | `token` | Makes this browser the only device of the link, and gives it a cookie |
| `POST /api/v1/share/traffic` | `token`, `after` | Answers with `state`: `new` when no device uses it yet, `other` when another one does, `expired`, or `active`. Only when it is `active`, `traffic` has the requests, without `event` |
| `POST /api/v1/share/renew` | `token`, `code` | After it expired: starts the same time again. Only on the device of the link |

Errors: `404` for a link that is wrong, withdrawn, or stopped, `403` on another device, `422` for a wrong code, `429` when `traffic` is asked more than 3 times per second, or after too many wrong codes.

---

Previous: [API: statistics and metrics](statistics.md) · Next: [API: replay and readiness](replay-and-readiness.md)
