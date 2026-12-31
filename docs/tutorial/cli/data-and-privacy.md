# Data and privacy in the CLI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [CLI tutorial](README.md)

Choose how long data stays on the server, how much is recorded, and what is hidden. The same topic for the [TUI](../tui/data-and-privacy.md) and the [web panel](../web/data-and-privacy.md).

## Keep less data

Your rules say that visitor data may stay for 14 days, and the field `national_id` may never be stored.

1. See what is kept now:

   ```sh
   rakitra-waf data status
   ```

2. Change it:

   ```sh
   rakitra-waf data set --event-days 14 --mask national_id
   ```

3. Read the warning, and answer `y`. Events that are older than 14 days are deleted and do not come back.

## data status

```
rakitra-waf data status [OPTIONS]
```

It has no options of its own.

```console
$ rakitra-waf data status
Events      30 days, 19 stored
Recordings  7 days, 26 stored, 10% of normal requests
Audit log   365 days, 36 stored
Database    1 MB of 1024 MB
Masked      passwords, tokens, cookies, authorization headers, and the like. Extra: none
Telemetry   none
```

| Line | Meaning |
|---|---|
| Events | Blocked and flagged requests |
| Recordings | Requests that are kept for [replay](replay-and-readiness.md#replay), with the share of normal requests |
| Audit log | Who changed what |
| Database | Size now, and the largest size. When it is full, the oldest recordings go first, then the oldest events |
| Masked | Values that are replaced before they are written. "Extra" are the names that you added |
| Telemetry | `none`. Rakitra WAF sends no usage data to anybody |

## data set

```
rakitra-waf data set [OPTIONS]
```

| Argument or option | Default | Meaning |
|---|---|---|
| `--event-days <EVENT_DAYS>` | not set | Days to keep events. |
| `--recording <RECORDING>` | not set | Record requests for replay. One of `true`, `false` |
| `--recording-days <RECORDING_DAYS>` | not set | Days to keep recordings. |
| `--sample <SAMPLE>` | not set | Percentage of normal requests to record. |
| `--audit-days <AUDIT_DAYS>` | not set | Days to keep the audit log, at least 30. |
| `--max-mb <MAX_MB>` | not set | Database size limit. |
| `--mask <MASK>` | not set | Extra names to mask, separated by commas. Write `--mask ""` to remove them all. |
| `--dry-run` | off | Only show the effect. Nothing changes. |
| `--yes` | off | Do not ask for confirmation. |
| `--accept-loosening` | off | With --yes: also accept changes that weaken protection. |

```console
$ rakitra-waf data set --event-days 14 --sample 5 --mask national_id,tax_id --dry-run
--- active
+++ new
@@ -85,6 +85,9 @@

 storage:
   path: /var/lib/rakitra-waf/rakitra-waf.db
+  event_days: 14
+  recording:
+    sample_percent: 5

 apps:
   - name: blog
@@ -100,5 +103,7 @@
     mode: block
 geoip:
   country: /var/lib/rakitra-waf/geoip/country.mmdb
+logging:
+  mask: [national_id, tax_id]
 exception 2: shop POST /admin/articles/* rules xss-001 in body:content, until 2027-01-28 17:40 UTC
 exception 1: shop GET /checkout rules traversal-001 in query:note, until 2027-01-28 17:40 UTC

This change weakens protection:
- events are kept for 14 days instead of 30, and anything over that is deleted
```

```console
$ rakitra-waf data set --sample 100 --mask national_id --yes
Applied as version 18.
```

More examples:

```sh
# Record nothing. Replay and readiness then have no data
rakitra-waf data set --recording false

# Keep recordings for two weeks, and let the database grow to 4 GB
rakitra-waf data set --recording-days 14 --max-mb 4096

# Keep the audit log for two years
rakitra-waf data set --audit-days 730

# Remove all extra names
rakitra-waf data set --mask ""
```

`--mask` replaces the whole list, so write all names. It hides values that are stored from now on. What is already in the database stays until its time is over.

A name is the name of a field, header, or cookie. A secret inside an address, such as `/reset/TOKEN`, is not masked.

---

Previous: [DNS in the CLI](dns.md) · Next: [Backup and restore in the CLI](backup-and-restore.md)
