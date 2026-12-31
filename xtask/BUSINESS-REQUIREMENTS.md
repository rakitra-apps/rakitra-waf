# Business requirements: Rakitra WAF

| | |
|---|---|
| Version | 1.0 (final) |
| Date | December 27, 2026 |
| Status | Final, development baseline |
| Companion document | [Documentation](../docs/README.md) |
| Model | Open source, self-hosted |
| License | AGPL-3.0 |

## 1. Summary

Rakitra WAF is a web application firewall (WAF) written in Rust. It aims to be easy to use without giving up security.

**Product promise:** a WAF you are not afraid to switch to block mode.

## 2. Background and problems

| ID | Problem | Answered by |
|---|---|---|
| P1 | People avoid block mode because real users might be blocked too | Detect mode, replay, false positive inbox |
| P2 | The WAF is installed but can be bypassed because of a configuration mistake | `rakitra-waf doctor` |
| P3 | Writing and tuning rules takes specialist skills | Wizard, application profiles, block explanations |
| P4 | Some operational features are paid extras in comparable products | All security features are free |

> These problems are product assumptions, to be validated through alpha releases.

## 3. Goals and success measures

The numbers below are proposed targets and have not been tested yet.

| ID | Goal | Measure |
|---|---|---|
| G1 | Quick to install | From install to the first protected application in under 15 minutes |
| G2 | Accurate | False positives below 0.1% on a public test set |
| G3 | Effective | Detection rate of at least 70% on the same public test set |
| G4 | Light | Added p99 latency below 5 ms on the reference test machine |
| G5 | Trustworthy | Anyone can reproduce the test results |

The test set, tool versions, and reference machine are fixed before the first measurement.

## 4. Users

| Persona | Needs |
|---|---|
| Developer or application owner | Quick protection without being a security expert |
| DevOps engineer or system administrator | Configuration as a file, an API, rollback |
| Security analyst | Flexible rules, virtual patching, auditing |

Main audience: small teams that run their own web applications and APIs.

## 5. Scope

**In scope:** protection for HTTP/1.1 and HTTP/2, REST APIs, reverse proxying, gRPC, WebSocket, a dashboard, and clustering.

**Out of scope:**
- Volumetric DDoS mitigation (this belongs in the network or a CDN)
- Replacing fixes in the application code
- A managed cloud service
- A CDN

## 6. Features

Every feature below **must be in the 1.0 release**, except for OP-24 and OP-25, which came after it.

### 6.1 Proxy and TLS

| ID | Feature |
|---|---|
| PX-01 | Reverse proxy for HTTP/1.1 and HTTP/2 |
| PX-02 | Many applications and domains without license limits |
| PX-03 | TLS, certificate upload, Let's Encrypt (ACME) |
| PX-04 | Upstream health checks |
| PX-05 | Real client IP handling with a trusted proxy list |
| PX-06 | WebSocket proxy |
| PX-07 | Load balancing |
| PX-08 | gRPC proxy and inspection |
| PX-09 | WebSocket message inspection |

### 6.2 Detection and protection

| ID | Feature |
|---|---|
| DT-01 | Input normalization and decoding (URL, Unicode, layered encoding) |
| DT-02 | Query, form, JSON, and multipart parsers |
| DT-03 | Detection of SQLi, XSS, RCE, path traversal, SSRF |
| DT-04 | Detection of XXE, LDAP, XPath, CRLF injection |
| DT-05 | Custom rules (conditions, operators, actions) |
| DT-06 | Anomaly score with a threshold per application |
| DT-07 | Manual virtual patching |
| DT-08 | IP and CIDR allow and deny lists |
| DT-09 | Size limits for headers, body, parameter count, and JSON depth |
| DT-10 | File upload checks (type, size, extension) |
| DT-11 | Response inspection (data leaks, stack traces) |
| DT-12 | Country and ASN blocking |
| DT-13 | Import of ModSecurity rules (SecRule) |
| DT-14 | Signed CVE virtual patch packages |
| DT-15 | Threat intelligence feeds |
| DT-16 | OWASP CRS compatibility |
| DT-17 | WASM-based rule plugins |
| DT-18 | Backdoor and webshell detection |

### 6.3 Bots, abuse, and access

| ID | Feature |
|---|---|
| AB-01 | Rate limiting per IP, path, and header |
| AB-02 | Brute force protection for login endpoints |
| AB-03 | Anti-bot challenge (proof of work) |
| AB-04 | CAPTCHA with a choice of providers |
| AB-05 | Behavior detection (scanning, error spikes) |
| AB-06 | Waiting room |
| AB-07 | Authentication in front of applications (OIDC, LDAP) |
| AB-08 | Simple password in front of an application |
| AB-09 | Dynamic protection (HTML/JS differs on every visit), per application |
| AB-10 | Anti-replay |

### 6.4 Ease of use (what sets it apart)

| ID | Feature | Safeguard |
|---|---|---|
| EZ-01 | `rakitra-waf doctor`: finds an exposed origin, fake IP headers, weak TLS | Advice only |
| EZ-02 | Detect mode per rule and per endpoint | Basic protection keeps blocking |
| EZ-03 | Rule replay against recorded traffic | Never sends requests to the application again |
| EZ-04 | Explanation of why a request was blocked | Administrators only |
| EZ-05 | Block ID on the error page | Rule details are not shown |
| EZ-06 | False positive inbox | Narrow, time-limited exceptions |
| EZ-07 | Configuration history, diff, and rollback | Never loosens anything on its own |
| EZ-08 | Setup wizard and application profiles (WordPress, Laravel, API, and other common technologies) | Profile rules start in detect mode. Applications that are not listed get the same core protection |
| EZ-09 | "Ready to block" recommendation | The administrator decides |
| EZ-10 | API schema learning and OpenAPI export | A schema must be approved before it is enforced |
| EZ-11 | Request validation against OpenAPI | Starts in detect mode |
| EZ-12 | GraphQL protection (depth, complexity) | Limits can be set per application |
| EZ-13 | AI Advisor: explains what was found and what to do next | Changes nothing by itself. Sees only what the person who asks may see, always masked. Only official providers. Off by default |
| EZ-14 | Incidents: events of one visitor as an attack chain, with reports in PDF, HTML, and Markdown | Made with fixed rules, without AI. Never blocks by itself. People only see the part about their own applications |
| EZ-15 | AI chat: questions in your own words about attacks, visitors, and settings | Only looks, and changes nothing. Sees only what the person who asks may see, always masked. Each conversation belongs to one person. Off by default, and turned on apart from the Advisor |

### 6.5 Operations and observability

| ID | Feature |
|---|---|
| OP-01 | One command install (binary or Docker Compose) |
| OP-15 | Single binary with no other service dependencies (Lite mode, SQLite) |
| OP-16 | systemd service, `.deb` and `.rpm` packages |
| OP-17 | OCI image for Docker and Podman (rootless included) |
| OP-18 | Kubernetes Helm chart (gateway and sidecar) |
| OP-19 | Kubernetes Ingress and Gateway API controller |
| OP-20 | Offline (air-gapped) install |
| OP-02 | YAML configuration with validation |
| OP-03 | Full CLI for every administration task, with JSON output for automation |
| OP-21 | TUI (interactive terminal interface): applications, live events, rules, exceptions, false positives, cluster |
| OP-22 | The web UI is optional and can be turned off completely |
| OP-23 | Signed backup, restore, and updates (online and offline) |
| OP-04 | Dashboard: applications, events, rules, exceptions |
| OP-05 | Management API with scoped tokens |
| OP-06 | Attack log, search, JSON export |
| OP-07 | Configurable log retention |
| OP-08 | Custom block page |
| OP-09 | Prometheus metrics |
| OP-10 | Webhook, Telegram, and Discord notifications |
| OP-11 | Advanced statistics and a live dashboard |
| OP-12 | SIEM integration (syslog) |
| OP-13 | Cluster synchronization |
| OP-14 | eBPF observability |
| OP-24 | DNS records at eleven providers: manage all records, make those of new applications, and certificates through DNS |
| OP-25 | The panel over HTTP inside of a VPN, never at a public address |

### 6.6 Product security

| ID | Feature |
|---|---|
| SC-01 | No default password |
| SC-02 | MFA (TOTP) for administrators |
| SC-03 | The admin panel is not exposed publicly by default |
| SC-04 | Passwords, tokens, and cookies are masked in logs and replay recordings |
| SC-05 | Audit log of administrator changes |
| SC-06 | Signed releases and rule packages |
| SC-07 | Role-based access control, for all or only some applications |

### 6.7 Interfaces: web UI, CLI, TUI

| Rule | Meaning |
|---|---|
| Equal | Every administration task can be done in the web UI, the CLI, or the TUI |
| One door | All three use the same API, so validation, permissions, and the audit log are the same |
| Local | The CLI and TUI on the same server connect over a Unix socket, without opening a port |
| Remote | Remote connections require TLS, a scoped token, and MFA at sign-in |
| No browser needed | First setup, creating the administrator, and enrolling MFA can all be done in a terminal |

Example commands (design):

```
rakitra-waf init
rakitra-waf app add shop --domain shop.example.com --upstream 127.0.0.1:3000
rakitra-waf events tail --app shop
rakitra-waf exception add --event <ID> --expires 7d --reason "false positive on checkout"
rakitra-waf doctor
rakitra-waf tui
```

### 6.8 Interface design

| ID | Requirement |
|---|---|
| UI-01 | Colors, typography, spacing, and radius follow the Rakitra design foundation |
| UI-02 | Light, dark, and follow-system themes |
| UI-03 | Status always uses a label, never color alone |
| UI-04 | Text on orange buttons is dark, for readable contrast |
| UI-05 | Initial JavaScript under 200 KB (gzip), other pages load when opened (target) |
| UI-06 | Fonts and assets ship inside the binary, without a CDN |
| UI-07 | The web UI works with a keyboard and on phone screens |
| UI-08 | The TUI works on an 80x24 terminal and supports `NO_COLOR` |

## 7. Business rules

| ID | Rule |
|---|---|
| BR-01 | Automation may suggest and tighten; loosening needs a person's approval |
| BR-02 | Every exception has a scope, owner, reason, and expiry |
| BR-03 | All security features are free |
| BR-04 | No telemetry without the user's consent |
| BR-05 | Code from other projects is used only when its license is compatible |

## 8. Non-functional requirements

| ID | Requirement |
|---|---|
| NF-01 | The data plane keeps serving with the last configuration when the control plane or database is down |
| NF-02 | Rule changes apply without a restart |
| NF-03 | Rule evaluation has time and memory limits |
| NF-04 | Writing logs does not hold up requests |
| NF-05 | On WAF engine errors: fail closed by default, configurable per application |
| NF-06 | Supports Linux x86_64 and arm64 |
| NF-07 | Security features are the same in every install method |
| NF-08 | The Lite data plane uses under 256 MB of RAM at 1,000 RPS (target) |
| NF-09 | Average inspection CPU under 0.5 ms per small GET request (target) |

## 9. Deployment and server requirements

### 9.1 Supported environments

| Environment | How |
|---|---|
| Linux without containers (VM, bare metal, VPS) | Binary and systemd |
| Docker, Podman | OCI image, Compose |
| Kubernetes | Helm chart, Ingress and Gateway API controller |
| Distributions without systemd (such as Alpine with OpenRC) | Static binary or an init script |
| Offline (air-gapped) servers | Complete install package |
| Windows Server | Not officially supported; use WSL2 or a Linux VM |
| macOS, BSD | For development, best effort |
| Shared hosting that cannot run processes | Not supported |

### 9.2 Modes

| Mode | Contents | Storage |
|---|---|---|
| Lite | One binary: proxy, engine, light panel | SQLite |
| Standard | Separate data plane and control plane | PostgreSQL |

### 9.3 Estimates for 1,000 RPS

Heavy features (full CRS, dynamic protection, response inspection) need more than the base figures.

These are planning estimates, not benchmark results. They assume small requests, mostly keep-alive connections, and the built-in rules (not the full CRS).

| Scenario | vCPU | RAM | Disk |
|---|---|---|---|
| Lite, minimum | 1 | 1 GB | 20 GB |
| Lite, recommended for production | 2 | 2 GB | 40 GB |
| Standard, everything on one server | 2 | 4 GB | 60 GB |
| Large bodies, many new TLS handshakes, or response inspection | 4 | 8 GB | 100 GB |

CPU: 1,000 requests x 0.5 ms = 0.5 core for inspection, not counting TLS, proxying, and logging.

Logs: 1,000 RPS is 86.4 million requests a day, so not all of them are stored. If 1% become 2 KB events, that is about 1.7 GB a day. Replay recordings use sampling and a disk limit.

## 10. Architecture

```
Internet
   |
   v
[ Data plane: Pingora + rakitra-engine ] ---> Application (upstream)
   ^                     |
   | rule snapshot       | events (asynchronous, already masked)
   |                     v
[ Control plane: API ] <-> [ SQLite / PostgreSQL ]
   ^
   |
[ Dashboard / CLI ]
```

Repository layout:

```
rakitra-waf/
  Cargo.toml            workspace
  crates/
    rakitra-proxy/      Pingora, TLS, ACME, load balancing
    rakitra-engine/     parsers, normalization, evaluation (no I/O)
    rakitra-detect/     SQLi, XSS, RCE, webshells
    rakitra-rules/      rule format and compiler
    rakitra-seclang/    SecLang and OWASP CRS
    rakitra-bot/        rate limits, challenge, anti-replay, dynamic protection
    rakitra-api/        OpenAPI schemas, GraphQL, gRPC
    rakitra-control/    REST API, authentication, storage
    rakitra-cluster/    node synchronization
    rakitra-plugin/     WASM runtime
    rakitra-ebpf/       eBPF program
    rakitra-client/     API client shared by the CLI and TUI
    rakitra-cli/        CLI and doctor
    rakitra-tui/        terminal interface
    rakitra-waf/        main binary (lite, proxy, control modes)
  web/                  Svelte frontend
  deploy/               docker, helm, systemd, packages
  tests/                integration, CRS regression, load
  fuzz/
```

Because the engine does no I/O, replay uses the same logic as live traffic.

## 11. Technology stack

Versions are pinned by `Cargo.lock` and the frontend lockfile.

### 11.1 Core (Rust)

| Need | Choice | Notes |
|---|---|---|
| Language | Rust stable | |
| Async runtime | Tokio | |
| Proxy | Pingora 0.9.1 or newer | 0.9.1 fixes a panic with Tokio 1.54+ |
| TLS | BoringSSL or OpenSSL through Pingora | Pick one at the start of the project |
| ACME | `instant-acme` | |
| Pattern matching | `regex`, `aho-corasick` | Linear time |
| SQLi/XSS | Own parsers | libinjection as a test baseline |
| SecLang / CRS | Own parser and evaluator | Tested with the CRS regression tests |
| Serialization | `serde`, `serde_json`, a maintained YAML crate | `serde_yaml` is deprecated |
| Hot reload | `arc-swap` | |
| CLI | `clap`, `clap_complete` (shell completion) | |
| TUI | `ratatui`, `crossterm` | |
| Errors and logs | `thiserror`, `tracing` | |

### 11.2 Control plane and data

| Need | Choice |
|---|---|
| REST API | `axum`, `utoipa` (OpenAPI) |
| Database access | `sqlx` |
| Database | SQLite (Lite), PostgreSQL (Standard) |
| High volume logs | ClickHouse (optional) |
| Rate limits across nodes | Redis or Valkey (optional, clusters only) |
| Node synchronization | gRPC with `tonic` and mTLS |
| Passwords | `argon2` (Argon2id) |
| MFA | TOTP (`totp-rs`) |
| SSO | `openidconnect`, `ldap3` |
| Metrics | Prometheus |

### 11.3 Advanced features

| Need | Choice | Notes |
|---|---|---|
| Plugins | Wasmtime | CPU and memory limits per plugin |
| eBPF | Aya | Linux only, needs privileges, can be turned off |
| gRPC | `prost`, `prost-reflect` | Inspection needs a schema descriptor |
| GraphQL | `async-graphql-parser` | Depth and complexity limits |
| GeoIP / ASN | `maxminddb` | Check the database license before bundling |
| CAPTCHA | Turnstile, hCaptcha, built-in proof of work | Proof of work also works offline |
| AI Advisor | API of an official provider (OpenAI, Anthropic, Google Cloud, DeepSeek) | Off by default, data is masked, no custom addresses |

### 11.4 Frontend

| Need | Choice |
|---|---|
| Framework | Svelte 5 (runes) and TypeScript |
| Build | Vite |
| Components | shadcn-svelte |
| Styling | Tailwind CSS v4 |
| API client | Generated from OpenAPI (`openapi-typescript`) |
| Live updates | Server-Sent Events |
| Tests | Vitest, Playwright |

The frontend is built into static files and embedded in the binary (`rust-embed`), so the server does not need Node.js.

### 11.5 Quality, releases, and supply chain security

| Need | Choice |
|---|---|
| Tests | `cargo test`, `proptest`, `cargo-fuzz`, `criterion` |
| WAF tests | GoTestWAF, BlazeHTTP, CRS regression tests |
| Load tests | `oha` or k6 |
| Linting and audits | `clippy`, `rustfmt`, `cargo-audit`, `cargo-deny` |
| Packages | musl and glibc builds, `cargo-deb`, `cargo-generate-rpm` |
| Releases | `cosign` signatures, CycloneDX SBOM |
| CI | GitHub Actions or similar |

### 11.6 AGPL-3.0 license

- Anyone who modifies Rakitra and lets people use it over a network must offer them the source code.
- The licenses of all dependencies and built-in rules are checked automatically with `cargo-deny`.
- Contributions use the DCO, and every source file has an SPDX `AGPL-3.0-only` header.
- Get legal advice before the public release.

## 12. Delivery order

This is the internal order. Version 1.0 is released only after **every** feature in section 6 is done.

| Stage | Contents | Done when |
|---|---|---|
| M1 | Proxy, TLS, logging with masking | Request smuggling tests pass |
| M2 | Engine, detection, rules, detect mode | Detection test results are recorded |
| M3 | Replay, false positives, rollback, `doctor` | Rules can be tried before they are turned on |
| M4 | API, CLI, TUI, dashboard, packages, Lite mode | 1,000 RPS load test |
| M5 | Bots, advanced rate limits, authentication | Challenge bypass tests |
| M6 | CRS, gRPC, GraphQL, WebSocket, API schemas | CRS regression recorded |
| M7 | Cluster, Kubernetes, WASM, eBPF, AI | Failover tests |
| M8 | Hardening | Version 1.0 |

## 13. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Bypass through parsing differences between the WAF and the application | High | Strict normalization, fuzzing, reject ambiguous requests |
| High false positive rate | High | Detect mode, replay |
| Vulnerable dependency | High | Automatic audits, quick updates |
| Sensitive data stored in recordings | High | Mask before storing, short retention |
| Every feature is required before release, so user feedback arrives very late | High | Publish a pre-release (alpha) at every stage |
| A similar Pingora-based project already exists | Medium | Focus on safe ease of use |

## 14. Decisions

| Decision | Status |
|---|---|
| License | Decided: AGPL-3.0 |
| Name | Decided: Rakitra WAF |
| Staged releases | Decided: an alpha at every stage, 1.0 once all features are done |
| Backend | Decided: Rust |
| Frontend | Decided: Svelte, Vite, shadcn-svelte |
| Fail open or fail closed | Decided: fail closed, configurable per application |
| Rule formats | Decided: YAML and SecLang |
| Team size and schedule | Set in a separate project plan |
