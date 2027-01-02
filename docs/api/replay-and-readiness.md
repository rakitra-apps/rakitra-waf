# API: replay and readiness

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

Replay tries settings on requests that were recorded. Nothing is sent to your application. Readiness tells you which rules can start to block.

The same tasks in the [CLI](../tutorial/cli/replay-and-readiness.md), the [TUI](../tutorial/tui/replay-and-readiness.md), and the [web panel](../tutorial/web/replay-and-readiness.md).

## Run a replay

Without other fields, it tries the current settings. To try something else, send one of `yaml` (a whole configuration file), `settings` (one application), or `rule` (one rule).

```
POST /api/v1/replay
```

Permission: `replay`.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `app` | text | optional | Only recordings of this application. |
| `enforce` | true or false | `false` | Try it as if everything in detect mode would block. |
| `id` | text | optional | Any new text, to ask for the progress with. |
| `limit` | number | optional | Largest number of results. |
| `rule` | object | optional | Another rule in that configuration, new or in the place of the one with its id. |
| `settings` | object | optional | Other settings for `app` in that configuration. |
| `since_hours` | number | optional | Only the last so many hours. |
| `yaml` | text | optional | The configuration to try. The active one when absent. |

```sh
curl -H "Authorization: Bearer $TOKEN" \
  --json '{"app": "shop", "since_hours": 24, "enforce": true}' \
  "$WAF/api/v1/replay"
```

Example answer:

```json
{
  "sample_percent": 100,
  "available": 48,
  "examined": 48,
  "complete": true,
  "without_body": 0,
  "errors": 0,
  "newly_blocked": 0,
  "newly_allowed": 0,
  "allowed_attacks": 0,
  "newly_flagged": 0,
  "cleared": 0,
  "same": 48,
  "rules": [],
  "samples": []
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `allowed_attacks` | number | Of `newly_allowed`, those known to be attacks. |
| `available` | number | Recordings in the chosen period. |
| `cleared` | number | Not blocked before, and does not match any rule now. |
| `complete` | true or false | Whether all of them were examined. |
| `errors` | number | Requests that could not be evaluated. |
| `examined` | number | How many recordings were tried. |
| `newly_allowed` | number | Requests that would no longer be blocked. |
| `newly_blocked` | number | Requests that would be blocked from now on. |
| `newly_flagged` | number | Matched a rule now, but not blocked. |
| `rules` | list of objects | Requests matched by each rule. Only rules with a difference. |
| `rules[].after` | number | How often the rule matched with the tried settings. |
| `rules[].before` | number | How often the rule matched with the current settings. |
| `rules[].rule` | text | ID of the rule. |
| `same` | number | Requests with the same result as before. |
| `sample_percent` | number | Of the ordinary requests, how many are recorded now. The others are not in the result. |
| `samples` | list of objects | Some of the requests that became blocked or allowed. |
| `samples[].app` | text | Name of the application. |
| `samples[].change` | text | `blocked` or `allowed`. |
| `samples[].event` | text | Id of the event, if there was one. |
| `samples[].method` | text | HTTP method. |
| `samples[].path` | text | Path of the request. |
| `samples[].rules` | list of objects | The rules that matched. |
| `samples[].rules[].location` | text | For example `query:id`. |
| `samples[].rules[].rule` | text | ID of the rule. |
| `samples[].time` | number | When it happened, in Unix milliseconds. |
| `without_body` | number | Recordings whose body is missing, so the result may be different for them. |

Errors: `401` without a valid token or session, `403` without the permission, `422` when a value is not valid or the action is not possible now.

With `enforce`, everything that is in detect mode is treated as if it blocks. Use it to see what would happen when you switch to block mode.

## Follow a replay

A replay of many recordings takes a while. Choose an `id` yourself in the request above, then ask with the same ID from another connection.

```
GET /api/v1/replay/{id}
```

Permission: `replay`.

| Parameter | Where | Type | Needed | Meaning |
|---|---|---|---|---|
| `id` | path | text | yes | ID of the item. |

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/replay/my-replay-1"
```

Example answer:

```json
{"examined": 0, "total": 0}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `examined` | number | How many recordings were tried. |
| `total` | number | How many recordings there are to try. |

Errors: `401` without a valid token or session, `403` without the permission, `404` when there is no such item, or the caller may not see it.

## Get readiness

```
GET /api/v1/readiness
```

Permission: `apps:read`.

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/readiness"
```

Example answer, shortened:

```json
[
  {
    "app": "blog",
    "rule": "sqli-001",
    "name": "SQL and NoSQL injection",
    "state": "waiting",
    "why": "needs more data: 1 of 7 days and 1 of 1000 requests",
    "days": 1,
    "requests": 1,
    "events": 0
  },
  {
    "app": "blog",
    "rule": "xss-001",
    "name": "Cross-site scripting",
    "state": "waiting",
    "why": "needs more data: 1 of 7 days and 1 of 1000 requests",
    "days": 1,
    "requests": 1,
    "events": 0
  },
  "..."
]
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `app` | text | Name of the application. |
| `days` | number | Days with traffic since the rule became what it is now. |
| `events` | number | How many events. |
| `name` | text | Name. |
| `requests` | number | How many requests. |
| `rule` | text | ID of the rule. |
| `state` | text | `ready`, `review` or `waiting`. |
| `why` | text | In the language of the user. |

Errors: `401` without a valid token or session, `403` without the permission.

`state` is one of these:

- `ready`: the rule recorded for long enough, without a likely mistake.
- `waiting`: it needs more days or more requests.
- `review`: there are possible false positives. Look at them first.

---

Previous: [API: live traffic](live-traffic.md) · Next: [API: API schemas](api-schema.md)
