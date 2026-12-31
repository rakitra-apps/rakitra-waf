# API: DNS

[Rakitra WAF documentation](../README.md) › [HTTP API](README.md)

Records at a DNS provider. The [web panel tutorial](../tutorial/web/dns.md) explains what they are for. The exact form of every body is in the [OpenAPI document](README.md#openapi-document).

`dns:read` and `dns:write` are only for admins, and for tokens that an admin makes.

## Settings

```
GET /api/v1/dns
POST /api/v1/dns
```

Permission: `dns:read` to see them, `config:write` to change them.

```sh
curl -H "Authorization: Bearer $TOKEN" --json '{"addresses": ["203.0.113.7"], "dry_run": true}' "$WAF/api/v1/dns"
```

| Field | Type | Meaning |
|---|---|---|
| `addresses` | list | Public addresses of this server. They stay when it is absent |
| `provider` | object | `name`, `kind`, and `credentials`, an object with all values that this kind needs. The present ones stay when it is absent. They are never sent back |
| `remove` | text | Name of a provider to forget. Its records stay |
| `dry_run`, `accept_loosening` | true or false | See [Plans and dry runs](README.md#plans-and-dry-runs) |

The answer to a change is a [plan](README.md#plans-and-dry-runs).

`GET` also answers with `kinds`: every provider that can be connected, with the names of its `credentials`, the types of records, the limits of the TTL, and whether it has a proxy, comments, and DNSSEC. Read it from there instead of writing it into your program:

```sh
curl -H "Authorization: Bearer $TOKEN" "$WAF/api/v1/dns" | jq '.kinds[] | {kind, credentials: [.credentials[].name]}'
```

## Test a provider, find the addresses

```
POST /api/v1/dns/test
GET /api/v1/dns/addresses
```

The test takes `provider` for one that is set up, or `kind` and `credentials` for one that is not saved yet. The addresses are the ones that the internet sees.

## Let domains lead here

```
POST /api/v1/dns/check
POST /api/v1/dns/link
POST /api/v1/dns/unlink
```

Permission: `dns:read` for `check`, which changes nothing, and `dns:write` for the others.

```sh
curl -H "Authorization: Bearer $TOKEN" --json '{"domains": ["shop.example.com"]}' "$WAF/api/v1/dns/check"
```

| Field | Type | Meaning |
|---|---|---|
| `domains` | list | At most 100 |
| `proxied` | true or false | Through the proxy of the provider, when `proxiable` is true in the answer. Its usual choice when absent |
| `vpn` | true or false | To the address in [`admin.vpn`](../configuration/server.md#in-a-vpn) |
| `replace` | list | Records from `before` of the check that may go. Others stay |

Each item in `domains` of the answer has `proxiable`, which says whether its provider has a proxy, and a `state`:

| State | Meaning |
|---|---|
| `here` | It leads here already |
| `add` | The records in `after` are missing |
| `elsewhere` | The records in `before` lead to another place |
| `manual` | No provider here has the domain. Make the records in `after` by hand |
| `unknown` | A CDN hides where it leads |
| `done` | The records were made |
| `failed` | See `note` |

When visitors come through the proxy, `proxy` has the `header` and the `networks` for [`client_ip`](../configuration/apps.md) of the application. Set them before you call `link`.

`unlink` takes `domains` and `dry_run`. It only removes records that Rakitra WAF made, and only for domains that nothing here uses. A dry run also lists those that are still in use.

## Addresses of Cloudflare

```
GET /api/v1/dns/networks
POST /api/v1/dns/networks
```

Permission: `dns:read` to see them, `config:write` to trust them.

`GET` answers with all `networks`, and with the `apps` and the `panel` that trust only some. `POST` takes `apps` and `panel`, and answers with a [plan](README.md#plans-and-dry-runs). Without a choice, it is for all from `GET`.

## Domains

```
GET /api/v1/dns/zones
GET /api/v1/dns/zones/{zone}
POST /api/v1/dns/zones/{zone}
```

Permission: `dns:read` to see them, `dns:write` to change them. The change takes `dnssec` and `flatten_all`, both true or false.

## Records

```
POST /api/v1/dns/zones/{zone}/search
POST /api/v1/dns/zones/{zone}/records
POST /api/v1/dns/zones/{zone}/import
GET /api/v1/dns/zones/{zone}/export
```

Permission: `dns:read` for `search` and `export`, `dns:write` for the others.

`search` takes `search`, `kind`, `proxied`, and `page`, all optional. `records` changes at most 200 at once, and does everything or nothing:

| Field | Type | Meaning |
|---|---|---|
| `add` | list | New records |
| `change` | list | Items with `before`, exactly as `search` gave it, and `after` |
| `remove` | list | Records exactly as `search` gave them |
| `dry_run` | true or false | Only show what would change |
| `accept_warnings` | true or false | Go on although there are `warnings` |

```sh
curl -H "Authorization: Bearer $TOKEN" \
  --json '{"add": [{"kind": "A", "name": "shop", "content": "203.0.113.7", "proxied": true}], "dry_run": true}' \
  "$WAF/api/v1/dns/zones/example.com/records"
```

The answer has `applied`, `changes`, `warnings`, and `note`. With warnings, the real call gets status `409` until you accept them. A record that was changed at the provider in the meantime gets status `422`. So does a record with `locked`, which says why it can only be changed at the provider.

---

Previous: [API: server](server.md) · Next: [Development](../development/README.md)
