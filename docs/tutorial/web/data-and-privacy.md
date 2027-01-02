# Data and privacy in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

What this server remembers about visitors, how long, and what it hides. Choose Settings, Data and privacy. Only admins see it. Nothing is sent to the makers of Rakitra WAF. The same topic for the [CLI](../cli/data-and-privacy.md) and the [TUI](../tui/data-and-privacy.md).

## How long to keep things

Older data is deleted by itself. Keeping less is better for privacy, keeping more helps to look back. Next to each line you see how much there is now.

| Setting | Meaning |
|---|---|
| Events | What was blocked or found suspicious |
| Recorded requests | Used to try out a change |
| Audit log | Who did what. At least 30 days |

## Record requests

With recorded requests you can see what a new rule would have done, before you turn it on. `Share of normal requests to record` says how many of the normal ones are kept. Requests that match a rule are always recorded.

If you turn `Record requests` off, [Try a change](replay-and-readiness.md#try-a-change) and [Ready to block?](replay-and-readiness.md) cannot tell you much.

## Disk space

When the Limit is reached, the oldest data is deleted first, even if it is not that old yet. The bar shows how much is used. `⚠ Almost full` means that this happens soon.

## Hide personal data

These values are replaced before anything is stored, so nobody can read them later. Passwords, Tokens, Cookies, and Sign-in headers are always hidden. Your own fields are not known, so add them under `Hide these fields too`.

Example: your shop asks for a national ID and a date of birth, and you want to keep less.

1. Set Events to `14` days and Recorded requests to `3` days.
2. In `Hide these fields too`, type `national_id` and press Enter. Then type `birth_date` and press Enter.
3. Choose `Review and save`, and then `Apply`.

New names count from now on. What was stored before stays as it is until it is deleted by itself.

## Live traffic

Adds a page that shows each request while it happens, and lets admins share it. Off until you turn it on. See [Live traffic](live-traffic.md).

---

Previous: [DNS in the web panel](dns.md) · Next: [Backup and restore in the web panel](backup-and-restore.md)
