# Users, tokens, and audit in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

People sign in with an account. Programs use a token. The audit log shows who did what. All three are under `7` Settings. The same topic for the [CLI](../cli/users-tokens-and-audit.md) and the [web panel](../web/users-tokens-and-audit.md).

## Users

Press `7`.

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
 [Users]  API tokens   Notifications   AI Advisor   Data and privacy   Configuration   Audit log
 People who may open the web panel. Everyone gets their own account, so that you can see who did what.

   EMAIL                                          NAME                           ROLE     STATUS       LAST SIGN-IN
 > alex@example.com                               Alex Doe                       admin    ● Active     30/12 00:48
   lee@example.com                                Lee Park                       operator ◐ Waiting    never
   mira@example.com                               Mira Tan                       operator ● Active     30/12 00:48

 Can do everything, also change rules and settings, and manage people. May use all applications. Signed in on 1
 device now.

 [n] invite  [m] change access  [r] reset sign-in  [d] turn off/on  [/] search  [Tab] switch tab  [?] help
```

| Column | Meaning |
|---|---|
| EMAIL, NAME | Who it is |
| ROLE | viewer, operator, or admin |
| STATUS | `● Active`. `◐ Waiting`: this person has to choose a password first. `○ Disabled`: turned off |
| LAST SIGN-IN | When this person last signed in |

| Key | What it does |
|---|---|
| `n` | [Invites someone](#invite-someone) |
| `m` | [Changes what someone may do](#change-access) |
| `r` | [Resets the sign-in](#someone-lost-a-password-or-phone) |
| `d` | [Turns an account off or on](#someone-leaves) |
| `/` | Searches the list |

If there is no account yet, make the first one with [`rakitra-waf init`](../cli/getting-started.md#init).

### Invite someone

Mira helps with the shop. She may decide about blocked visitors, but not change rules.

1. Press `n`.

   ```text
   ┌ Invite someone ──────────────────────────────────────────────────────────┐
   │ > Email                                                                  │
   │   Role          < Viewer: only looks >                                   │
   │   Applications                                                           │
   │                                                                          │
   │ They choose their own password.                                          │
   │                                                                          │
   │                                                                          │
   └──────────────────────────────────────────────────────────────────────────┘
   [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
   ```

2. Type `mira@example.com` as Email.
3. Choose `Operator: daily work` as Role.
4. Type `shop` in Applications. Empty means all, also those that you add later.
5. Press Enter twice. You see a token once. Press `c` to copy it.
6. Send the token to Mira in a safe way, together with the address of the panel. On the page `/setup` she chooses her own password and connects her phone.

The token works once, for 24 hours.

| Role | What it may do |
|---|---|
| Viewer | Only looks |
| Operator | Decides about blocked visitors, makes exceptions, blocks IPs, and turns protection on or off |
| Admin | Everything, also rules, settings, and people. An admin always has all applications |

### Change access

Select a person and press `m`. Change Role or Applications, press Enter, and approve. It works right away, also for someone who is signed in.

```text
┌ What lee@example.com may do ─────────────────────────────────────────────┐
│ > Role          < Operator: daily work >                                 │
│   Applications  shop                                                     │
│                                                                          │
│ An operator decides about blocked visitors, makes exceptions, blocks     │
│ IPs, and turns protection on or off. An admin also changes rules and     │
│ settings, and manages people.                                            │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

### Someone lost a password or phone

Select the person and press `r`. The old password and phone stop working right away. You get a new token to give to this person, as with an invitation. Make sure that you really talk to your colleague, for example by calling them.

### Someone leaves

Select the person and press `d`. They are signed out everywhere and cannot sign in. Press `d` again later to turn the account on. The password and phone from before then work again. Also withdraw the [tokens](#api-tokens) that this person knows.

## API tokens

Press `7`, then Tab.

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users  [API tokens]  Notifications   AI Advisor   Data and privacy   Configuration   Audit log
 A token is a password for a program, such as a script. Give each program its own, with only what it needs.

   NAME                                               STATUS     APPLICATIONS              ENDS        LAST USED
 > t                                                  ● Active   all                       31/12 00:49 30/12 00:49

 Made by uid 1000. May use: Events (view)

 [n] new  [d] withdraw  [h] show ended  [/] search  [Tab] switch tab  [?] help
```

The columns show the name, whether it works, for which applications, when it ends, and when it was last used. Below the list you see who made it and what it may do.

| Key | What it does |
|---|---|
| `n` | [Makes a token](#make-a-token) |
| `d` | Withdraws it. Programs that use it are refused right away |
| `h` | Shows also the ones that have ended, or hides them again |
| `/` | Searches the list |

### Make a token

Press `n`.

```text
┌ New token ───────────────────────────────────────────────────────────────┐
│ > Name                                                                   │
│   What it may do  events:read                                            │
│   Applications                                                           │
│   Ends after      90d                                                    │
│                                                                          │
│ Which program it is for.                                                 │
│                                                                          │
│                                                                          │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | What to type | Example |
|---|---|---|
| Name | Which program it is for | `dashboard` |
| What it may do | One or more [permissions](../../api/README.md#permissions), with a space or comma in between | `events:read apps:read` |
| Applications | Empty means all | `shop` |
| Ends after | A number of days | `90d` |

Press Enter twice. The token is shown once. Press `c` to copy it, store it in the program, and press Enter.

The line below the field lists all permissions. Give a program only what it needs: a dashboard that shows events needs `events:read` and nothing else. A token cannot manage people or other tokens.

## Audit log

Press `7`, then Tab six times. Nobody can change this list, not even an admin.

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users   API tokens   Notifications   AI Advisor   Data and privacy   Configuration  [Audit log]
 Who did what, and when. Nobody can change it, not even an admin.

   TIME        WHO                    DID WHAT                                    ABOUT                 RESULT
 > 30/12 00:58 alex                   made a backup                                                     ✓ Succeeded
   30/12 00:58 alex                   added to the IP and country lists           deny ip in all applic ✕ Refused
   30/12 00:58 alex                   removed from the IP and country lists       1 entries             ✕ Refused
   30/12 00:58 alex                   ended an exception                          exception 99          ✕ Refused
   30/12 00:49 uid 1000                created an API token                        t (events:read)       ✓ Succeeded
   30/12 00:49 uid 1000                created an API token                        x (events:read)       ✕ Refused
   30/12 00:49 uid 1000                created an API token                        x (nope)              ✕ Refused
   30/12 00:49 uid 1000                created an API token                        x (accounts:write)    ✕ Refused
   30/12 00:49 uid 1000                turned an account off                       user 99               ✕ Refused
   30/12 00:49 uid 1000                made an exception                                                 ✕ Refused
   30/12 00:49 uid 1000                added to the IP and country lists           deny ip in all applic ✕ Refused
   30/12 00:49 uid 1000                changed the protection of an application    shop                  ✕ Refused
   30/12 00:49 uid 1000                changed the protection of an application    shop                  ✕ Refused
   30/12 00:49 uid 1000                changed the AI Advisor                      OpenAI                ✓ Succeeded
   30/12 00:49 uid 1000                changed the AI Advisor                      OpenAI                ✓ Succeeded
   30/12 00:49 uid 1000                let a locked visitor sign in again          shop                  ✓ Succeeded
   30/12 00:49 uid 1000                deleted a backup                            rakitra-waf-20261229- ✓ Succeeded
   30/12 00:49 uid 1000                made a backup                                                     ✓ Succeeded
   30/12 00:49 uid 1000                cancelled restoring a backup                                      ✓ Succeeded
 ...
 [Enter] details  [f] filter  [m] load older  [x] export  [/] search  [Tab] switch tab  [?] help
```

| Column | Meaning |
|---|---|
| TIME | When |
| WHO | An account, a token, or a user of this server |
| DID WHAT | The action |
| ABOUT | What it was done to |
| RESULT | `✓ Succeeded`, `✕ Refused`: the change was not valid, or `⊘ Not permitted`: this person may not do it |

| Key | What it does |
|---|---|
| Enter | [Shows the details](#see-the-details-of-an-entry) |
| `f` | [Filters the list](#filter-the-audit-log) |
| `m` | Loads older entries |
| `x` | Writes everything that matches the filter to a new file, one JSON object per line |
| `/` | Searches the entries that are loaded |

### See the details of an entry

```text
┌ What happened ───────────────────────────────────────────────────────────────────────────────┐
│ alex (uid 1000) tested the address of an application                                         │
│                                                                                              │
│ Result        ✓ Succeeded                                                                    │
│ Time          2026-12-30 01:08 +07:00                                                        │
│ Action        app.test-upstream                                                              │
│ What          127.0.0.1:3000                                                                 │
│ How           in the terminal screens, from local                                            │
│ Details                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
[↑↓] scroll  [Esc] close
```

How says which interface was used, and from which address. `local` is this server itself.

### Filter the audit log

```text
┌ Filter audit log ────────────────────────────────────────────────────────┐
│ > Who                                                                    │
│   About          < Everything >                                          │
│   From the last                                                          │
│                                                                          │
│ Their email, or the name of a token.                                     │
└──────────────────────────────────────────────────────────────────────────┘
[↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
```

| Field | Meaning |
|---|---|
| Who | An email address, or the name of a token |
| About | Everything, or one subject, such as Signing in, People, Rules, or Backups |
| From the last | Such as `24h` or `7d`. Empty means everything |

Example: who changed the settings this week? Press `f`, choose Configuration in About, type `7d`, and press Enter.

---

Previous: [AI Advisor and AI chat in the TUI](ai-advisor-and-chat.md) · Next: [Notifications, metrics, and syslog in the TUI](notifications-metrics-and-syslog.md)
