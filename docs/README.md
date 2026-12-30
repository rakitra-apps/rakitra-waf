# Rakitra WAF documentation

Rakitra WAF is a web application firewall that you run on your own server. It stands in front of your website or API, stops attacks, and passes the other requests on.

> [!IMPORTANT]
> Version 1.0 is new, and has not run for a long time on real servers yet. Try it on a test server first, and start in detect mode, which only records.

## Find what you need

| I want to | Read |
|---|---|
| Know what problem this solves, and whether it fits me | [Background](background.md) |
| Understand the words, such as mode, score, and exception | [Concepts](concepts.md) |
| Install it | [Installation](installation/README.md) |
| Protect my first application | [First setup](installation/first-setup.md) |
| Use the command line | [CLI tutorial](tutorial/cli/README.md) |
| Use the terminal interface | [TUI tutorial](tutorial/tui/README.md) |
| Use the web panel | [Web panel tutorial](tutorial/web/README.md) |
| Look up a setting in the configuration file | [Configuration](configuration/README.md) |
| Read the IP address of visitors in my application | [What your application knows about a visitor](configuration/visitor-information.md) |
| Write a script or connect another system | [HTTP API](api/README.md) |
| Change the code | [Development](development/README.md) |
| Solve a problem | [Troubleshooting](troubleshooting.md) |
| Know what the license allows | [License](license.md) |

## New here?

Read these four pages in order. After the last one, your application is protected.

1. [Concepts](concepts.md)
2. [Installation](installation/README.md), and the page for your way to install
3. [First setup](installation/first-setup.md)
4. [Move from detect to block](installation/first-setup.md#step-6-move-from-detect-to-block)

## Three ways to do the same work

The command line, the terminal interface, and the web panel use the same server and show the same data. You can switch between them at any time. The [comparison table](tutorial/README.md) shows where each task is in all three.

## Examples in these pages

All examples use the same made-up data:

| Example | Meaning |
|---|---|
| `shop` | An application |
| `shop.example.com` | Its domain |
| `127.0.0.1:3000` | The address where the application runs |
| `203.0.113.9` | A visitor who sends attacks |
| `alex@example.com` | An admin |
| `RKT-6821-082E` | The ID of a blocked request |

Lines that start with `$` are commands. Type them without the `$`. The lines below are the answer.

After a package install, commands on the server need `sudo`. The examples leave it out to keep them short.

---

Next: [Background](background.md)
