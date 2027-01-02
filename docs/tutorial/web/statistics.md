# Statistics in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

How much traffic there is, who attacks, and how fast requests are handled. Choose Activity, Statistics. The same topic for the [CLI](../cli/statistics.md) and the [TUI](../tui/statistics.md).

## Choose what you see

| Control | Meaning |
|---|---|
| Time range | 1 hour, 24 hours, 7 days, 30 days, or Custom. With Custom you fill in From and To |
| Application | One, or all |
| Real-time | Shows the requests of each second in the last minute, under `Right now` |
| `Download CSV` | The numbers over time, for a spreadsheet |
| `Download JSON` | Everything on this page, for a program |

## The numbers

| Name | Meaning |
|---|---|
| Request | All requests in this period |
| Blocked | Requests that were refused |
| Flagged | Requests that were recorded, but let through |
| Error 4xx/5xx | Answers with an error. 4xx is usually a mistake of the visitor, such as a page that does not exist. 5xx is a problem of your application. Blocked requests are not counted |
| Inspection p99 | The time that Rakitra WAF needs to inspect a request. 99 of 100 requests stay below it |
| Response time p99 | The whole time until your application answered, for 99 of 100 requests |

The text next to a number compares it with the previous period of the same length.

## Charts and lists

| Part | What you see |
|---|---|
| Traffic | Requests, blocked requests, and errors over time. Point at the chart to read a moment, or use the arrow keys. `View as a table` shows the numbers |
| Kinds of attacks | Such as SQL injection or Path traversal |
| Where attacks come from | Countries. Needs a [location database](ips-and-countries.md#install-a-location-database) |
| Most active attackers | Addresses with the most events |
| Most attacked pages | Pages, with the application |
| Rules that matched most | A table with Rule, Events, Blocked, and Reported mistakes |

Select a line in a list to see its events. A rule with many reported mistakes may need an [exception](false-positives-and-exceptions.md), or should only record.

## Find who attacks you most

1. Set Time range to `7 days`.
2. Select the first line of `Most active attackers`. You see what this visitor did.
3. Open an event and choose `Block IP`.
4. Come back after a day. The line should not grow anymore.

---

Previous: [False positives and exceptions in the web panel](false-positives-and-exceptions.md) · Next: [Live traffic](live-traffic.md)
