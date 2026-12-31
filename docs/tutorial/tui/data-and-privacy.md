# Data and privacy in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

What this server remembers about visitors, how long, and what it hides. Press `7`, then Tab four times. The same topic for the [CLI](../cli/data-and-privacy.md) and the [web panel](../web/data-and-privacy.md).

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users   API tokens   Notifications   AI Advisor  [Data and privacy]  Configuration   Audit log
 What this server remembers about visitors, how long, and what it hides. Nothing is sent to the makers of
 Rakitra WAF.

 Events        kept 30 days, 32 now
 Requests      kept 7 days, 59 now, with 100% of the normal ones
 Audit log     kept 365 days, 129 now
 Disk space    1 MB of at most 1024 MB
 Hidden too    national_id

 Passwords, tokens, cookies, and authorization headers are always hidden, before anything is stored. Older data is
 deleted by itself.

 [e] change  [Tab] switch tab  [?] help
```

| Line | Meaning |
|---|---|
| Events | Requests that looked like an attack: how long they are kept, and how many there are |
| Requests | Recorded requests, also normal ones. [Try a change](replay-and-readiness.md#try-a-change) uses them |
| Audit log | Who did what |
| Disk space | How much is used, and the maximum |
| Hidden too | Names of fields that you added |

## Change it

Press `e`.

```text
┌ Data and privacy ────────────────────────────────────────────────────────┐
│ > Events (days)        30                                                │
│   Record requests      < Yes >                                           │
│   Requests (days)      7                                                 │
│   Normal requests (%)  100                                               │
│   Audit log (days)     365                                               │
│   Disk limit (MB)      1024                                              │
│   Hide these too       national_id                                       │
│                                                                          │
│ What was blocked or found suspicious.                                    │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Events (days) | How long events are kept |
| Record requests | Yes or No. If No, Try a change and Ready to block? have no data |
| Requests (days) | How long recorded requests are kept |
| Normal requests (%) | The share of normal requests to record. What a rule finds is always recorded |
| Audit log (days) | At least 30 |
| Disk limit (MB) | When it is reached, the oldest data is deleted first, even if it is not that old yet |
| Hide these too | Names of fields in your forms or addresses, separated by commas |

Passwords, tokens, cookies, and authorization headers are always hidden, before anything is stored. Your own fields are not known, so add them.

Example: your shop asks for a national ID and a date of birth, and you want to keep less.

1. Press `e`.
2. Change Events (days) to `14` and Requests (days) to `3`.
3. In `Hide these too`, type `national_id, birth_date`.
4. Press Enter, read the change, and press Enter.

New names count from now on. What was stored before stays as it is until it is deleted by itself. Data that is older than the new number of days is deleted soon after the change.

---

Previous: [DNS in the TUI](dns.md) · Next: [Backup and restore in the TUI](backup-and-restore.md)
