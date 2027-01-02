# Live traffic

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

Watch each request while it happens, hear when something is wrong, and share the view with someone who has no account. It is off until an admin turns it on. Only the web panel shows it. The [CLI](../cli/statistics.md#share) and the [TUI](../tui/statistics.md#share-the-live-traffic) can make a link.

## Turn it on

1. Choose Settings, Data and privacy.
2. Turn on `Live traffic`.
3. To share it, also turn on `Allow links for people without an account`, and choose how many links can exist at the same time.
4. Choose `Review and save`, and then `Apply`.

The same settings are in the configuration file under [`live_traffic`](../../configuration/server.md#live_traffic).

## Watch it

The menu now has `Live traffic`, below Home. When it is turned off, the menu does not show it.

The map shows requests on their way from their country to your server. What is blocked breaks on the shield. What was found but let through goes on, in yellow. Above the map are the requests per second, and how many passed, were flagged, or were blocked since you opened the page. They count every request. On a busy site the map only shows some of them, up to 40 each second. At most a quarter of those were blocked or flagged, attacks first, but up to 5 each second are always shown. So look at the numbers, not at the colors, to see how much is blocked. The place of the server on the map is always the same, because Rakitra WAF does not know where yours is. Requests without a known country start at the left edge.

The list below has the time, the result, the method and path, the country, the IP address, and the kind of attack. Countries need a [location database](ips-and-countries.md#install-a-location-database).

- Select a request to see its details. `Show the event` opens everything that is known about an attack.
- `Pause the list` holds the list, so that you can read. The button in the corner of the map stops only the animation.
- When your device asks for less motion, the map stands still until you choose `Play animation`.

The last 200 requests of each application are kept, only in memory. On a busy site not every normal request fits: at most 20 normal ones each second per application. The page says how many more there were. The query, such as `?q=shoes`, is never shown. Values that look like secrets are masked.

## Sound and alarm

Sounds are off at first. Choose `Sound and alarm`, and turn on `Play sounds`. Each sound has its own switch and a button `Try`.

| Sound | When |
|---|---|
| A request that passed | A normal request |
| A blocked request | Refused, but not because of an attack: a limit, a denied country, or a wrong password |
| An attack | An attack was recognized, blocked or not |
| The alarm for dangerous attacks | See below |

A browser stays silent until you click on the page. `Turn on sound` appears when that is needed.

A dangerous attack shows a red warning that stays until you close it, also without sound. One of these is enough:

| Condition | At first |
|---|---|
| An attack was not blocked | On |
| One request has a high score | 10 or more |
| Many attacks within a minute | 20 or more |

You can change or turn off each of them, choose which kinds of attacks count, or turn off the whole warning. The alarm takes about 3 seconds and is silent for the next 30 seconds. More attacks are counted in the same warning.

These settings belong to this browser. They only work while the page is open. For messages at other times, set up [notifications](notifications-metrics-and-syslog.md#notifications).

## Share it

Only admins can make a link.

1. In Live traffic, choose `Share`.
2. Choose the applications, how long the link works (7 days at most), and how IP addresses are shown.
3. Type the code from your authenticator app, and choose `Create link`.
4. Copy the link and send it over a safe channel. It is shown only once.

| IP addresses of visitors | What the other person sees |
|---|---|
| Hide | None |
| Shorten | The network, such as `203.0.113.x` |
| Show | The whole address. This is personal data, so think about who gets the link |

The other person sees the map, and the list with the reason why something was blocked. They do not see headers, form data, or anything else of the panel.

> [!NOTE]
> A link only works where the panel can be opened. When the panel is only on this server or in a VPN, others need [remote access](getting-started.md#open-the-panel-for-other-computers) first.

### One link, one device

A link belongs to the first browser in which someone chooses `Use it on this device`. Opening it before that changes nothing. All other browsers are refused, also another browser on the same computer. Make one link for each person.

### After it expired

The link asks for a 6-digit code. The admin who made it types a code from their authenticator app, in the browser that uses the link. Then it works as long as before, with the same address. Recovery codes are not accepted.

## Manage links

`Share` lists all links, with the device, its address, and when it was last seen.

| Button | What it does |
|---|---|
| `Release the device` | The present device stops at once, and the next one that uses the link takes its place. For a new phone, or after cookies were deleted |
| `Withdraw` | The link stops at once, and for good |

Links also stop when their creator is not an active admin anymore. Everything about links is in the [audit log](users-tokens-and-audit.md#audit-log).

## What it costs

Measured on an Apple Silicon Mac on January 2, 2027, with the program, the application, and the visitors on the same computer.

| | Turned off | On, nobody watches | 1 link open | 50 links open |
|---|---|---|---|---|
| Time for half of the requests | 0.087 ms | 0.087 ms | 0.087 ms | 0.087 ms |
| Time for 99 of 100 requests | 0.141 ms | 0.142 ms | 0.143 ms | 0.142 ms |
| Memory of the server | 26 MB | 26 MB | 27 MB | 28 MB |
| CPU while there are no visitors | 0.3% of one core | 0.3% | 0.4% | 5% |
| Network to all who watch, under heavy traffic | 0 | 0 | 9 KB/s | 410 KB/s |

The differences in time are smaller than what this measurement can tell apart. Nothing is written to the disk for the requests. Each open page counts as one link that is open.

In the browser, the page took 10 to 15% of one core while the map was moving, with 12 requests each second as well as with 3,000, because the map only draws some of them. It took under 2% when the site was quiet or the animation was paused. It used 7 to 14 MB of memory.

---

Previous: [Statistics in the web panel](statistics.md) · Next: [Replay and readiness in the web panel](replay-and-readiness.md)
