# API: sign-in

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

These calls are what the web panel uses. For a script, [make a token](users-and-tokens.md#create-a-token) instead, because signing in needs a code from an authenticator app each time.

`curl` keeps the session in a file. The examples save it in `cookies.txt` with `-c` and send it with `-b`. Every `POST` here needs an `Origin` header with the address of the panel.

## Check whether an admin exists

The panel calls this to decide between the sign-in page and the setup page.

```
GET /api/v1/auth/setup
```

No sign-in is needed.

```sh
curl "$WAF/api/v1/auth/setup"
```

Example answer:

```json
{"needed": false}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `needed` | true or false | Whether there is no admin account yet. |

## Sign in with a password

The first of two steps. The `ticket` in the answer is needed for the second step.

```
POST /api/v1/auth/login
```

No sign-in is needed.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `email` | text | required | Email address. |
| `password` | text | required | Password. |

```sh
curl -H "Origin: $WAF" \
  --json '{"email": "alex@example.com", "password": "YOUR_PASSWORD"}' \
  "$WAF/api/v1/auth/login"
```

Example answer, shortened:

```json
{"ticket": "415b9331bd3121d9..."}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `ticket` | text | Text that links the two steps of a sign-in. Send it to `/auth/verify` |

Errors: `401` when the email or password is wrong, `403` without an `Origin` header, `429` after too many wrong attempts.

After five wrong attempts, further attempts are refused for 1 to 15 minutes.

## Sign in with a code

The second step. `code` is the six-digit code from the authenticator app, or one of the recovery codes. A recovery code works once.

```
POST /api/v1/auth/verify
```

No sign-in is needed.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `code` | text | required | From the authenticator, or a recovery code. |
| `ticket` | text | required | Text that links the two steps of a sign-in. Send it to `/auth/verify` |

```sh
curl -H "Origin: $WAF" -c cookies.txt \
  --json '{"ticket": "9f1c4b0e7a...", "code": "123456"}' \
  "$WAF/api/v1/auth/verify"
```

Example answer:

```json
{"message": "Signed in as alex@example.com."}
```

The answer has one field, `message`, with a sentence that says what happened.

Errors: `401` when the code or ticket is wrong, `403` without an `Origin` header, `429` after too many wrong attempts.

Save the cookie from the answer. In `curl`, `-c cookies.txt` does that.

## See who is signed in

Works for sessions and for tokens. It is a quick way to test a token and to see what it may do.

```
GET /api/v1/auth/me
```

Anyone who is signed in may call this.

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/auth/me"
```

Example answer, shortened:

```json
{
  "name": "mira@example.com",
  "role": "operator",
  "scopes": ["apps:read", "apps:mode", "rules:read", "access:read", "access:write", "..."],
  "apps": ["shop"],
  "recovery_codes": 10
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `apps` | list of texts | The only applications they may use. All when empty. |
| `name` | text | Email address, or a description when it is not a person with an account. |
| `recovery_codes` | number | Recovery codes that were not used yet. Absent when there is no account. |
| `role` | text | `viewer`, `operator` or `admin`. Absent for a token. |
| `scopes` | list of texts | For example `events:read`. |

Errors: `401` without a valid token or session.

For a token, `name` is `token` with its name, and `role` is `null`.

## Change your own password

All your other sessions end. This only works with a session, because a token has no password.

```
POST /api/v1/auth/password
```

Anyone who is signed in may call this.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `current` | text | required | Current password. |
| `password` | text | required | Password, at least 12 characters. |

```sh
curl -b cookies.txt -H "Origin: $WAF" \
  --json '{"current": "YOUR_PASSWORD", "password": "YOUR_NEW_PASSWORD"}' \
  "$WAF/api/v1/auth/password"
```

Example answer:

```json
{"message": "Password changed. Other sessions were ended."}
```

The answer has one field, `message`, with a sentence that says what happened.

Errors: `401` without a valid token or session, `422` when a value is not valid or the action is not possible now.

## Sign out

```
POST /api/v1/auth/logout
```

Anyone who is signed in may call this.

```sh
curl -b cookies.txt -H "Origin: $WAF" -X POST "$WAF/api/v1/auth/logout"
```

Example answer:

```json
{"message": "You are signed out."}
```

The answer has one field, `message`, with a sentence that says what happened.

Errors: `401` without a valid token or session, `422` when a value is not valid or the action is not possible now.

## Look at an invitation

An invitation is a token that lets someone make their own account. It works once, for 24 hours. This call shows what it is for and does not use it up.

```
POST /api/v1/auth/invitation
```

No sign-in is needed.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `token` | text | required | The token from the invitation. |

```sh
curl -H "Origin: $WAF" \
  --json '{"token": "INVITATION_TOKEN"}' \
  "$WAF/api/v1/auth/invitation"
```

Example answer:

```json
{"email": "sam@example.com", "name": "Sam Lee", "role": "operator", "expires": 1798652919406}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `email` | text | Absent when the first administrator chooses it. |
| `expires` | number | When it ends, in Unix milliseconds. |
| `name` | text | Name. |
| `role` | text | `viewer`, `operator`, or `admin` |

Errors: `403` without an `Origin` header, `422` when a value or the invitation token is not valid.

## Choose a password for a new account

The answer has the key for an authenticator app. The account does not exist until the next call succeeds.

```
POST /api/v1/auth/enroll
```

No sign-in is needed.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `email` | text | optional | Only used when the invitation has none. |
| `name` | text | optional | Name. |
| `password` | text | optional | Password, at least 12 characters. |
| `token` | text | optional | The token from the invitation. |

```sh
curl -H "Origin: $WAF" \
  --json '{"token": "INVITATION_TOKEN", "name": "Sam Lee", "password": "YOUR_NEW_PASSWORD"}' \
  "$WAF/api/v1/auth/enroll"
```

Example answer, shortened:

```json
{
  "secret": "YOUR_SECRET_KEY",
  "uri": "otpauth://totp/Rakitra%20WAF:sam@example.com?secret=YOUR_SECRET_KEY&issuer=Rakitra%20WAF",
  "qr": ["1111111000101101111010111010101111111", "1000001011000010101010100011001000001", "..."]
}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `qr` | list of texts | The same as a QR code: rows of `0` and `1`, where `1` is dark. |
| `secret` | text | To type in by hand. |
| `uri` | text | The same key as an `otpauth://` address. |

Errors: `403` without an `Origin` header, `422` when a value or the invitation token is not valid.

`email` and `name` are only needed when the invitation does not have them. That is the case for the very first admin.

## Finish a new account

Send a code from the authenticator app that now has the key. The answer shows ten recovery codes, only once. Save them where the phone is not needed to read them.

```
POST /api/v1/auth/confirm
```

No sign-in is needed.

The body is JSON:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `code` | text | required | The first code of the authenticator. |
| `token` | text | required | The token from the invitation. |

```sh
curl -H "Origin: $WAF" -c cookies.txt \
  --json '{"token": "INVITATION_TOKEN", "code": "123456"}' \
  "$WAF/api/v1/auth/confirm"
```

Example answer, shortened:

```json
{"email": "sam@example.com", "recovery_codes": ["bhed-j3bx-tzm2-4qyg", "035a-z65f-gwnm-sn7e", "..."]}
```

| Field of the answer | Type | Meaning |
|---|---|---|
| `email` | text | Email address. |
| `recovery_codes` | list of texts | Only shown once. Each of them replaces the authenticator once. |

Errors: `403` without an `Origin` header, `422` when a value or the invitation token is not valid.

---

Previous: [HTTP API](README.md) · Next: [API: users and tokens](users-and-tokens.md)
