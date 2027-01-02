# API: statistics and metrics

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

The same numbers in the [CLI](../tutorial/cli/statistics.md), the [TUI](../tutorial/tui/statistics.md), and the [web panel](../tutorial/web/statistics.md).

## Get statistics

Requests, attacks, and response times over a time range of up to 90 days. Give `hours`, or `since` and `until`.

```
GET /api/v1/statistics
```

Permission: `events:read`.

| Parameter | Where | Type | Needed | Meaning |
|---|---|---|---|---|
| `app` | query | text | no | Only this application. |
| `hours` | query | number | no | 24 when nothing is chosen. |
| `since` | query | number | no | Start of the time range, in Unix milliseconds. Use it with `until`, in place of `hours`. |
| `until` | query | number | no | End of the time range, in Unix milliseconds. |

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/statistics?app=shop&hours=24"
```

Example answer, shortened:

```json
{
  "since": 1798479900000,
  "until": 1798566496778,
  "step": 900000,
  "totals": {
    "requests": 87,
    "blocked": 11,
    "flagged": 12,
    "client_errors": 8,
    "server_errors": 0,
    "inspection": {"p50": 0.144, "p95": 1.152, "p99": 18.432},
    "total": {"p50": 0.704, "p95": 1.92, "p99": 18.432}
  },
  "previous": null,
  "series": [
    {
      "time": 1798479900000,
      "requests": 0,
      "blocked": 0,
      "flagged": 0,
      "client_errors": 0,
      "server_errors": 0
    },
    {
      "time": 1798480800000,
      "requests": 0,
      "blocked": 0,
      "flagged": 0,
      "client_errors": 0,
      "server_errors": 0
    },
    "..."
  ],
  "apps": [{"app": "shop", "requests": 87, "blocked": 11, "flagged": 12}],
  "categories": [
    {"name": "path_traversal", "events": 11, "blocked": 3},
    {"name": "login", "events": 5, "blocked": 4},
    "..."
  ],
  "countries": [{"name": "ID", "events": 1, "blocked": 1}],
  "clients": [
    {"ip": "203.0.113.9", "country": null, "asn": null, "events": 8, "blocked": 7},
    {"ip": "127.0.0.1", "country": "ID", "asn": null, "events": 7, "blocked": 1},
    "..."
  ],
  "paths": [
    {"app": "shop", "path": "/login", "events": 5, "blocked": 4},
    {"app": "shop", "path": "/search", "events": 5, "blocked": 3},
    "..."
  ],
  "rules": [
    {"id": "traversal-001", "name": "Path traversal", "events": 11, "blocked": 3, "mistakes": 0},
    {"id": "login:login", "name": null, "events": 5, "blocked": 4, "mistakes": 0},
    "..."
  ]
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `apps` | list of objects | Numbers per application. |
| `apps[].app` | text | Name of the application. |
| `apps[].blocked` | number | How many requests were blocked. |
| `apps[].flagged` | number | How many requests were recorded as attacks but let through. |
| `apps[].requests` | number | How many requests. |
| `categories` | list of objects | By the category of the rules: a detector, `custom`, `limit`, `access` or `removed`. |
| `categories[].blocked` | number | How many requests were blocked. |
| `categories[].events` | number | How many events. |
| `categories[].name` | text | Name. |
| `clients` | list of objects | Addresses that sent the most attacks. |
| `clients[].asn` | number | Number of the network the visitor comes from. |
| `clients[].blocked` | number | How many requests were blocked. |
| `clients[].country` | text | Two-letter country code of the visitor. |
| `clients[].events` | number | How many events. |
| `clients[].ip` | text | IP address. |
| `countries` | list of objects | Countries that sent the most attacks. |
| `countries[].blocked` | number | How many requests were blocked. |
| `countries[].events` | number | How many events. |
| `countries[].name` | text | Name. |
| `paths` | list of objects | Paths that were attacked most. |
| `paths[].app` | text | Name of the application. |
| `paths[].blocked` | number | How many requests were blocked. |
| `paths[].events` | number | How many events. |
| `paths[].path` | text | Ends with `*` when the rest differs between requests. |
| `previous` | object | The same length of time before that. Absent when not all of it was counted. |
| `previous.blocked` | number | How many requests were blocked. |
| `previous.client_errors` | number | Answers with 4xx, without blocked requests. |
| `previous.flagged` | number | Something was found, but they were let through. |
| `previous.inspection` | object | What the inspection added. Absent when there were no requests. |
| `previous.inspection.p50` | number | Half of the requests were faster than this, in milliseconds. |
| `previous.inspection.p95` | number | 95 of 100 requests were faster than this, in milliseconds. |
| `previous.inspection.p99` | number | 99 of 100 requests were faster than this, in milliseconds. |
| `previous.requests` | number | How many requests. |
| `previous.server_errors` | number | Answers with 5xx, without blocked requests. |
| `previous.total` | object | From the request to the end of the answer, with the upstream and the network. |
| `previous.total.p50` | number | Half of the requests were faster than this, in milliseconds. |
| `previous.total.p95` | number | 95 of 100 requests were faster than this, in milliseconds. |
| `previous.total.p99` | number | 99 of 100 requests were faster than this, in milliseconds. |
| `rules` | list of objects | Rules that matched most. |
| `rules[].blocked` | number | How many requests were blocked. |
| `rules[].events` | number | How many events. |
| `rules[].id` | text | ID of this item. |
| `rules[].mistakes` | number | Groups of events that people reported as mistakes, at any time. |
| `rules[].name` | text | Absent for built-in checks, and when the rule does not exist anymore. |
| `series` | list of objects | The numbers over time. |
| `series[].blocked` | number | How many requests were blocked. |
| `series[].client_errors` | number | Answers with a status from 400 to 499. |
| `series[].flagged` | number | How many requests were recorded as attacks but let through. |
| `series[].requests` | number | How many requests. |
| `series[].server_errors` | number | Answers with a status of 500 or higher. |
| `series[].time` | number | When it happened, in Unix milliseconds. |
| `since` | number | Start of the time range, in Unix milliseconds. |
| `step` | number | Milliseconds between the points of the series. |
| `totals` | object | Sums over the whole time range. |
| `totals.blocked` | number | How many requests were blocked. |
| `totals.client_errors` | number | Answers with 4xx, without blocked requests. |
| `totals.flagged` | number | Something was found, but they were let through. |
| `totals.inspection` | object | What the inspection added. Absent when there were no requests. |
| `totals.inspection.p50` | number | Half of the requests were faster than this, in milliseconds. |
| `totals.inspection.p95` | number | 95 of 100 requests were faster than this, in milliseconds. |
| `totals.inspection.p99` | number | 99 of 100 requests were faster than this, in milliseconds. |
| `totals.requests` | number | How many requests. |
| `totals.server_errors` | number | Answers with 5xx, without blocked requests. |
| `totals.total` | object | From the request to the end of the answer, with the upstream and the network. |
| `totals.total.p50` | number | Half of the requests were faster than this, in milliseconds. |
| `totals.total.p95` | number | 95 of 100 requests were faster than this, in milliseconds. |
| `totals.total.p99` | number | 99 of 100 requests were faster than this, in milliseconds. |
| `until` | number | End of the time range, in Unix milliseconds. |

Errors: `401` without a valid token or session, `403` without the permission, `422` when a value is not valid or the action is not possible now.

`inspection` is the time that Rakitra WAF needed. `total` also includes your application. Both are in milliseconds.

## Get visitors

Who visits, from which country, and which pages they open.

```
GET /api/v1/statistics/audience
```

Permission: `events:read`.

| Parameter | Where | Type | Needed | Meaning |
|---|---|---|---|---|
| `app` | query | text | no | Only this application. |
| `hours` | query | number | no | 24 when nothing is chosen. |
| `since` | query | number | no | Start of the time range, in Unix milliseconds. Use it with `until`, in place of `hours`. |
| `until` | query | number | no | End of the time range, in Unix milliseconds. |

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/statistics/audience?app=shop&hours=24"
```

Example answer, shortened:

```json
{
  "since": 1798477200000,
  "country_database": true,
  "addresses": 12,
  "visitors": 13,
  "attackers": 7,
  "countries": [{"name": "", "requests": 77, "blocked": 11}, {"name": "ID", "requests": 9, "blocked": 0}],
  "statuses": [{"name": "200", "requests": 67, "blocked": 0}, {"name": "401", "requests": 8, "blocked": 0}, "..."],
  "browsers": [{"name": "curl", "requests": 84, "blocked": 11}, {"name": "Other", "requests": 2, "blocked": 0}],
  "systems": [{"name": "Other", "requests": 86, "blocked": 11}],
  "referrers": [],
  "pages": [
    {"app": "shop", "path": "/products", "requests": 21},
    {"app": "shop", "path": "/api/products/*", "requests": 20},
    "..."
  ]
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `addresses` | number | Different IP addresses. An estimate, exact to about 3 percent. |
| `attackers` | number | Different addresses that a rule was triggered by. |
| `browsers` | list of objects | Which browsers visitors use. |
| `browsers[].blocked` | number | How many requests were blocked. |
| `browsers[].name` | text | Name. |
| `browsers[].requests` | number | How many requests. |
| `countries` | list of objects | All of them. The name is empty for addresses that are not in the database. |
| `countries[].blocked` | number | How many requests were blocked. |
| `countries[].name` | text | Name. |
| `countries[].requests` | number | How many requests. |
| `country_database` | true or false | Whether a database for countries is installed. Without one, no request has a country. |
| `pages` | list of objects | Answered with success. Without images, scripts and styles. |
| `pages[].app` | text | Name of the application. |
| `pages[].path` | text | Ends with `*` when the rest differs between requests. |
| `pages[].requests` | number | How many requests. |
| `referrers` | list of objects | Other sites that led here. |
| `referrers[].blocked` | number | How many requests were blocked. |
| `referrers[].name` | text | Name. |
| `referrers[].requests` | number | How many requests. |
| `since` | number | Start of the time range, in Unix milliseconds. |
| `statuses` | list of objects | Status codes of the answers. |
| `statuses[].blocked` | number | How many requests were blocked. |
| `statuses[].name` | text | Name. |
| `statuses[].requests` | number | How many requests. |
| `systems` | list of objects | Operating systems. |
| `systems[].blocked` | number | How many requests were blocked. |
| `systems[].name` | text | Name. |
| `systems[].requests` | number | How many requests. |
| `visitors` | number | Different combinations of address and browser. An estimate, like `addresses`. |

Errors: `401` without a valid token or session, `403` without the permission, `422` when a value is not valid or the action is not possible now.

## Follow live numbers

The connection stays open and sends one message per second as server-sent events. The first message has the last minute, and each later one has one second. Stop `curl` with Ctrl+C.

```
GET /api/v1/statistics/live
```

Permission: `events:read`.

| Parameter | Where | Type | Needed | Meaning |
|---|---|---|---|---|
| `app` | query | text | no | Only this application. |

```sh
curl -N -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/statistics/live?app=shop"
```

Example answer, shortened:

```
data: [{"time":1798566436000,"requests":0,"blocked":0,"flagged":0},{"time":1798566437000,"requests":0,"blocked":0,"flagged":0},{"time":1798566438000,"requests":0,"blocked":0,"flagged":0},{"time":1798566439000,"requests":0,"blocked":0,"flagged":0},{"time":1798566440000,"requests":0,"blocked":0,"flagg…

data: [{"time":1798566496000,"requests":2,"blocked":1,"flagged":0}]

data: [{"time":1798566497000,"requests":0,"blocked":0,"flagged":0}]

data: [{"time":1798566498000,"requests":0,"blocked":0,"flagged":0}]


```

Errors: `401` without a valid token or session, `403` without the permission, `422` when a value is not valid or the action is not possible now, `429` while too many live views are open.

| Field of each number | Meaning |
|---|---|
| `time` | Start of the second, in Unix milliseconds |
| `requests` | How many requests came in |
| `blocked` | How many were blocked |
| `flagged` | How many were recorded as attacks but let through |

## Get metrics for Prometheus

The text format that Prometheus reads. For a Prometheus server, the separate [metrics endpoint](../configuration/integrations.md#metrics) is easier to set up.

```
GET /api/v1/metrics
```

Permission: `events:read`.

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/metrics"
```

Example answer, shortened:

```
# HELP rakitra_waf_requests_total Requests, by what happened to them
# TYPE rakitra_waf_requests_total counter
rakitra_waf_requests_total{app="blog",result="passed"} 0
rakitra_waf_requests_total{app="blog",result="flagged"} 1
rakitra_waf_requests_total{app="blog",result="blocked"} 0
rakitra_waf_requests_total{app="shop",result="passed"} 64
rakitra_waf_requests_total{app="shop",result="flagged"} 12
rakitra_waf_requests_total{app="shop",result="blocked"} 12
# HELP rakitra_waf_error_responses_total Error responses, without blocked requests
# TYPE rakitra_waf_error_responses_total counter
rakitra_waf_error_responses_total{app="blog",class="4xx"} 0
rakitra_waf_error_responses_total{app="blog",class="5xx"} 0
rakitra_waf_error_responses_total{app="shop",class="4xx"} 8
rakitra_waf_error_responses_total{app="shop",class="5xx"} 0
# HELP rakitra_waf_rule_matches_total Matches of each rule
# TYPE rakitra_waf_rule_matches_total counter
rakitra_waf_rule_matches_total{app="blog",rule="blog-secret-files"} 1
rakitra_waf_rule_matches_total{app="blog",rule="blog-wp-config"} 1
rakitra_waf_rule_matches_total{app="blog",rule="traversal-001"} 1
rakitra_waf_rule_matches_total{app="shop",rule="login:login"} 5
rakitra_waf_rule_matches_total{app="shop",rule="rce-001"} 2
rakitra_waf_rule_matches_total{app="shop",rule="shop-secret-files"} 3
rakitra_waf_rule_matches_total{app="shop",rule="sqli-001"} 3
rakitra_waf_rule_matches_total{app="shop",rule="traversal-001"} 11
…
```

Errors: `401` without a valid token or session, `403` without the permission.

---

Previous: [API: false positives and exceptions](exceptions.md) · Next: [API: live traffic](live-traffic.md)
