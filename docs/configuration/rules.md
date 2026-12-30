# Rules

[Rakitra WAF documentation](../README.md) › [Configuration](README.md)

## Detectors

A rule with a `detector` looks for one kind of attack.

```yaml
rules:
  - { id: sqli-001, name: SQL and NoSQL injection, detector: sql_injection, mode: block }
```

The configuration file of the packages has all of these except the last two. `malformed_body` starts in `detect`, the others in `block`. They block as soon as the application is in block mode.

| Detector | What it finds |
|---|---|
| `sql_injection` | Database commands in a value, such as `' OR 1=1 --`. Also NoSQL |
| `xss` | Scripts that would run in the browser of another visitor |
| `command_injection` | Commands or code that the server could run, such as `; cat /etc/passwd` |
| `path_traversal` | Paths that lead out of a folder, such as `../../etc/passwd` |
| `ssrf` | Addresses inside your own network, which would make the server call itself |
| `xxe` | XML that loads an external file |
| `ldap_injection` | Characters that change an LDAP search |
| `xpath_injection` | Characters that change an XPath search |
| `crlf` | Line breaks that would add a header to an answer |
| `webshell` | Files or requests for a program that gives an attacker control |
| `upload` | Files of a dangerous type, such as `.php` |
| `malformed_body` | A body that breaks its own format, such as broken JSON. Some normal clients send these |
| `data_leak` | In responses: keys and credentials |
| `error_leak` | In responses: stack traces and database errors |

The two for responses are off until you add them:

```yaml
  - { id: leak-001, name: Keys and credentials, detector: data_leak, mode: detect }
  - { id: leak-002, name: Stack traces and database errors, detector: error_leak, mode: detect }
```

They hold the start of each response until it is inspected, and ask your application not to compress it.

## Settings of a rule

| Setting | Default | Meaning |
|---|---|---|
| `id` | required | Short unique name. `graphql`, `grpc`, and `openapi` are taken |
| `name` | required | What people see |
| `detector` | absent | One of the detectors above. A rule has either `detector` or `when` |
| `when` | absent | Your own condition, see below |
| `mode` | `detect` | `detect`, `block`, or `off` |
| `action` | `score` | `score` adds points. `block` refuses at once, whatever the threshold is. `allow` skips all rules after this one |
| `score` | `5` | Points for `action: score` |
| `apps` | `[]` | Only these applications. All when empty |
| `note` | absent | Why the rule exists, such as a ticket number |
| `expires` | absent | Last day it works, such as `2027-01-31`. It ends when that day ends in UTC |
| `upload` | absent | Only for the detector `upload`, see below |

`upload` has three settings:

| Setting | Meaning |
|---|---|
| `upload.max_bytes` | Largest file |
| `upload.allow_extensions` | Only these types, such as `[jpg, png, pdf]` |
| `upload.deny_extensions` | These types in addition to the dangerous ones, such as `[svg]` |

## Your own conditions

`when` compares one part of the request with a value:

```yaml
  - id: block-old-export
    name: Old export page
    mode: block
    action: block
    apps: [shop]
    when: { field: path, equals: /export.php }
```

### Fields

| Field | What it is |
|---|---|
| `method` | `GET`, `POST`, and so on |
| `ip` | Address of the visitor. `equals` and `in` also take networks such as `203.0.113.0/24` |
| `country` | Two-letter code. Needs a GeoIP database |
| `asn` | Number of the network. Needs a GeoIP database |
| `path` | Path without the query |
| `args` | Any parameter in the query or body |
| `query` | Any parameter in the query |
| `body` | Any value in the body |
| `filename` | Name of an uploaded file |
| `header:NAME` | A header, such as `header:user-agent` |
| `cookie:NAME` | A cookie |
| `param:NAME` | One parameter in the query or body |

### Comparisons

| Comparison | True when |
|---|---|
| `equals` | The value is exactly this |
| `contains` | The value has this text in it |
| `starts_with` | The value starts with this |
| `ends_with` | The value ends with this |
| `regex` | The value fits this regular expression |
| `in` | The value is one of a list |
| `greater_than`, `less_than` | The value is a number above or below this |
| `exists` | `true`: the field is there. `false`: it is missing |

Add `ignore_case: true` to treat capital and small letters the same.

### Combine conditions

`all` needs every condition, `any` needs one, and `not` turns a condition around. They can be nested up to 8 levels.

Only allow the admin pages from one country:

```yaml
  - id: admin-country
    name: Admin pages only from Indonesia
    mode: detect
    action: block
    apps: [shop]
    when:
      all:
        - { field: path, starts_with: /admin }
        - not: { field: country, in: [ID] }
```

A virtual patch closes one known hole until the application is repaired:

```yaml
  - id: patch-001
    name: Format parameter on /report
    mode: detect
    action: block
    apps: [shop]
    note: CVE-2026-0001
    expires: 2027-01-31
    when:
      all:
        - { field: path, equals: /report }
        - { field: "param:format", regex: "[^a-z]" }
```

Try a rule before you add it, with [`rule test`](../tutorial/cli/rules.md#rule-test).

### Order

Rules run from top to bottom. This only matters for `action: allow`, which skips the rules below it. New `allow` rules are put at the top.

## Rule sets

You can use the [OWASP Core Rule Set](https://coreruleset.org/) (CRS) or an export of ModSecurity rules. They are not included. Download them, for example to `/etc/rakitra-waf/crs`, and check them first:

```sh
rakitra-waf rule-set check /etc/rakitra-waf/crs
```

```yaml
rule_sets:
  - { id: crs, path: /etc/rakitra-waf/crs, mode: detect, paranoia: 1, threshold: 5 }
```

| Setting | Default | Meaning |
|---|---|---|
| `id` | required | Name of the set |
| `path` | required | Folder of the CRS, a folder with `.conf` files, or one file |
| `mode` | `detect` | `detect` or `block` |
| `paranoia` | `1` | From 1 to 4. Higher finds more, and makes more mistakes |
| `threshold` | `5` | Score at which the set refuses a request. It counts on its own |
| `apps` | `[]` | Only these applications. All when empty |

Lines that are not supported have no effect. `rule-set check` and `rule-set list` show them.

## Feeds

Lists and packages from other servers.

```yaml
feeds:
  threat:
    - { name: botnet, url: "https://feeds.example.com/ip.txt", mode: detect, interval_hours: 24 }
  patches:
    url: https://feeds.example.com/patch.json
    public_key: /etc/rakitra-waf/patch.pem
```

| Setting | Default | Meaning |
|---|---|---|
| `threat[].name` | required | Name in events |
| `threat[].url` | required | Text file with one address or network per line. A line that starts with `#` is a comment |
| `threat[].mode` | `detect` | `detect` records visitors on the list, `block` refuses them |
| `threat[].interval_hours` | `24` | How often the list is downloaded |
| `patches.url` | required | Package with virtual patches |
| `patches.public_key` | required | PEM file with the key that the package is signed with |

A patch is never applied by itself. You choose each one, see [Rule packages and feeds](../tutorial/cli/rule-packages-and-feeds.md).

---

Previous: [What your application knows about a visitor](visitor-information.md) · Next: [Integrations](integrations.md)
