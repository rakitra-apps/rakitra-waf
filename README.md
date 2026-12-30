<div align="center">

<a href="https://github.com/rakitra-apps/rakitra-waf">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/public/logo-dark.svg">
    <img src="web/public/logo-light.svg" alt="Rakitra WAF" width="360">
  </picture>
</a>

<br><br>

**A self-hosted web application firewall that you are not afraid to switch to block mode.**

See why a request was flagged, try a change on recorded traffic first, and undo it when needed.

[![CI](https://github.com/rakitra-apps/rakitra-waf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rakitra-apps/rakitra-waf/actions/workflows/ci.yml?query=branch%3Amain)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19031/badge)](https://www.bestpractices.dev/projects/19031)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/rakitra-apps/rakitra-waf/badge)](https://scorecard.dev/viewer/?uri=github.com/rakitra-apps/rakitra-waf)
[![Release](https://img.shields.io/github/v/release/rakitra-apps/rakitra-waf?color=orange)](https://github.com/rakitra-apps/rakitra-waf/releases)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Rust 1.100](https://img.shields.io/badge/rust-1.100-b7410e?logo=rust&logoColor=white)](rust-toolchain.toml)
[![Linux: amd64 and arm64](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-555?logo=linux&logoColor=white)](#quick-start)

[Quick start](#quick-start) · [Features](#features) · [Documentation](https://waf.rakitra.app/docs/) · [Changelog](CHANGELOG.md) · [Contributing](#contributing)

</div>

> [!IMPORTANT]
> **Version 1.0 is new, and has not run for a long time on real servers yet.** Every required feature has a test or a report. Try it on a test server first, and start in detect mode, which only records. There has been no outside security audit. [Progress](xtask/PROGRESS.md) says what was measured and what was not.

## What it does

Rakitra WAF stands in front of your website or API. It inspects every request, stops attacks, and forwards the rest to your application. Your application does not have to change, whatever language or framework it uses.

```mermaid
flowchart LR
    V[Visitors] --> W[Rakitra WAF]
    W -->|normal requests| A[Your application]
    W -->|attacks| B[Blocked, with an ID]
```

Every blocked request has an ID, and the ID tells you why. This is a path traversal attempt:

```console
$ rakitra-waf events show RKT-3514-BBC3
RKT-3514-BBC3  blocked with status 403
Application  shop
Request      GET /download
Score        5 of a limit of 5

Why
  traversal-001  Path traversal
    Parameter "file" points to a file outside the intended folder.
    »../«../etc/passwd
```

<sub>Output shortened.</sub>

## See it

The home page shows who visits, what was blocked, and what needs your attention:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/panel-home-dark.png">
  <img src="docs/images/panel-home-light.png" alt="Home page of the web panel: requests, visitors, and blocked attacks of the last 24 hours, a world map of where traffic comes from, live requests per second, and the latest attacks">
</picture>

An incident puts the requests of one attacker together, and shows how far the attack went:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/panel-incident-dark.png">
  <img src="docs/images/panel-incident-light.png" alt="Page of an incident in the web panel: 13 requests of one visitor, the five stages of an attack with the number of blocked requests, buttons to download a report, and a timeline">
</picture>

<sub>The web panel with made-up data. The command line and the terminal interface work with the same data.</sub>

## Features

| | |
|---|---|
| **Stops attacks** | SQL and NoSQL injection, XSS, command execution, path traversal, SSRF, XXE, webshells, dangerous uploads, and more. OWASP CRS and ModSecurity rules can be imported. |
| **Goes live safely** | Record first and block later. Try changes on recorded traffic, let real visitors through with narrow exceptions, and go back to an earlier configuration. |
| **Holds back bots** | Rate limits, login protection, browser challenges, CAPTCHA, a waiting room, and a sign-in page in front of an application. |
| **Protects APIs** | Learns what your API is used for and guards that list. Checks GraphQL, gRPC, and WebSocket. |
| **Explains what happened** | Puts the requests of one attacker together as an incident, with a report as PDF, HTML, or Markdown. An optional AI Advisor and AI chat explain events. They are off by default and cannot change anything. |
| **Works as a proxy** | HTTP/1.1, HTTP/2, WebSocket, and gRPC, with certificates from Let's Encrypt, load balancing, health checks, and reload without restart. |
| **Fits your work** | Web panel in five languages, command line, and terminal interface. Accounts with MFA and roles, audit log, encrypted backups, Prometheus metrics, notifications, and syslog. |

## Quick start

You need a Linux server, amd64 or arm64. Ports 80 and 443 must be free there.

**1. Install**

```sh
curl -fsSL https://waf.rakitra.app/install.sh | sudo sh
sudo systemctl enable --now rakitra-waf
```

The [script](deploy/site/install.sh) adds a signed package repository for `apt`, `dnf`, or `apk`, so that new versions come with the updates of your system. You can also [add it by hand](docs/installation/linux-packages.md).

**2. Create your account and add your application**

Replace the domain, and the address where your application runs:

```sh
sudo rakitra-waf init
sudo rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000
sudo rakitra-waf app check shop
```

**3. Open the web panel on your own domain**

Point a domain to the server, open port 9443 in its firewall, and use your own IP address for `--allow`. The certificate comes from Let's Encrypt.

```sh
sudo rakitra-waf panel open waf.example.com --accept-terms --allow 203.0.113.7
sudo systemctl restart rakitra-waf
```

The panel is then at `https://waf.example.com:9443`. Without a domain, use an [SSH tunnel](docs/installation/first-setup.md#step-2-open-the-web-panel).

**4. Start to block when you are ready**

Your application starts in **detect** mode: attacks are recorded, and nothing is blocked. Look at what was found for a few days, then:

```sh
sudo rakitra-waf app mode shop block       # go back with: app mode shop detect
```

Read [Move from detect to block](docs/installation/first-setup.md#step-6-move-from-detect-to-block) before you do this, and [Turn on HTTPS](docs/installation/first-setup.md#step-5-turn-on-https) for certificates.

### Other ways to install

| Where | How |
|---|---|
| Docker, with the image `ghcr.io/rakitra-apps/rakitra-waf` | [Docker](docs/installation/docker.md) |
| Kubernetes | [Kubernetes](docs/installation/kubernetes.md) |
| Older Linux, or a server without internet | [Offline package](docs/installation/offline-package.md) |
| Your own computer, to try it or to develop | [Run from source](#run-from-source) |

## Measurements

| What | Result |
|---|---|
| Attacks caught (BlazeHTTP test set) | 92.25% |
| Normal requests wrongly blocked (same test set) | 0.042% |
| Added delay at 1,000 requests per second, p99 | 0.34 ms for HTTP GET, 2.47 ms for HTTPS GET |
| Memory in that test | at most 55 MB |

These are our own measurements, in block mode with the [example configuration](examples/rakitra-waf.yaml). Delay and memory were measured in a virtual machine with 2 vCPUs and 4 GB. No firewall catches everything: keep your application updated too. [How this was measured, and which attacks still get through](xtask/PROGRESS.md#measurements).

## Documentation

Read the documentation at [waf.rakitra.app/docs](https://waf.rakitra.app/docs/), with search. The same pages are in [this repository](docs/README.md).

| I want to | Read |
|---|---|
| Know what it solves, and whether it fits me | [Background](docs/background.md) |
| Install it and protect my first application | [Installation](docs/installation/README.md) |
| Learn every function, step by step | [Tutorials](docs/tutorial/README.md) for the web panel, TUI, and command line |
| Look up a setting | [Configuration](docs/configuration/README.md) |
| Connect my own program | [HTTP API](docs/api/README.md) |
| Solve a problem | [Troubleshooting](docs/troubleshooting.md) |
| Understand or change the code | [Development](docs/development/README.md) |
| Know what is new | [Changelog](CHANGELOG.md) |
| Know what comes next | [Roadmap](ROADMAP.md) |
| Know what is finished and what is not | [Progress](xtask/PROGRESS.md) |

## Run from source

You need Rust (the version is in `rust-toolchain.toml`), a C compiler, Perl, `cmake`, Node.js 24, and pnpm.

```sh
cd web && pnpm install && pnpm build && cd ..
cargo build --release

mkdir -p dev-run
sed -e 's|/run/rakitra-waf|dev-run|' -e 's|/var/lib/rakitra-waf|dev-run|' examples/rakitra-waf.yaml > dev-run/rakitra-waf.yaml
target/release/rakitra-waf run --config dev-run/rakitra-waf.yaml
```

Send an attack from a second terminal, and see that it was blocked:

```sh
export RAKITRA_WAF_SOCKET=dev-run/admin.sock
curl -i -H 'Host: shop.example.com' 'http://127.0.0.1:8080/download?file=../../etc/passwd'
target/release/rakitra-waf events list
```

Normal requests go to `127.0.0.1:3000`, so start an application there to see them arrive.

## Get help

Ask questions and share ideas in [Discussions](https://github.com/rakitra-apps/rakitra-waf/discussions). [SUPPORT.md](SUPPORT.md) says where to go with what.

## Contributing

Bug reports, ideas, and pull requests are welcome. Start with an [issue](https://github.com/rakitra-apps/rakitra-waf/issues/new/choose), and read [CONTRIBUTING.md](CONTRIBUTING.md) before you write code: it explains the branches, the commit messages, and how to run all checks on your own computer. [GOVERNANCE.md](GOVERNANCE.md) says who decides, and how to become a maintainer. Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Thank you to everyone who has contributed:

<a href="https://github.com/rakitra-apps/rakitra-waf/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=rakitra-apps/rakitra-waf&max=500" alt="Avatars of everyone who has contributed to Rakitra WAF">
</a>

## Sponsors

Rakitra WAF is free, and has no paid version. If it helps you, you can [sponsor its development](https://github.com/sponsors/ibnusurkati). [SPONSORS.md](SPONSORS.md) says what the money is for, and thanks everyone who helps.

## Security

Did you find a security problem, or a way to get past the detection? Please do not open a public issue. [SECURITY.md](SECURITY.md) says how to report it in private, and what happens next.

## License

[AGPL-3.0-only](LICENSE). You may use, change, and share Rakitra WAF. If you change it and let people use it over a network, you must offer them your source code. The packages contain the [licenses of the parts made by others](docs/license.md#parts-made-by-others).
