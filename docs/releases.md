# Releases

[Rakitra WAF documentation](README.md)

All versions, the newest first. The version is a link to everything that changed in it.

| Version | Date | In short | Files |
|---|---|---|---|
| [1.3.0](../CHANGELOG.md#130---2027-01-01) | 2027-01-01 | Manage DNS at eleven providers, get certificates through DNS, and open the web panel in a VPN without a domain or with your own certificate. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.3.0) |
| [1.2.1](../CHANGELOG.md#121---2026-12-31) | 2026-12-31 | Documentation for private access, updates, and certain versions. The program works the same as 1.2.0. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.2.1) |
| [1.2.0](../CHANGELOG.md#120---2026-12-31) | 2026-12-31 | The web panel works behind Cloudflare and other CDNs, and a Quick start shows every step from an empty server to a protected website. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.2.0) |
| [1.1.0](../CHANGELOG.md#110---2026-12-31) | 2026-12-31 | The web panel opens on your own domain without a port or a restart, and the QR code for your phone can be scanned. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.1.0) |
| [1.0.2](../CHANGELOG.md#102---2026-12-30) | 2026-12-30 | A website with the documentation, and a better page for visitors who were blocked. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.0.2) |
| [1.0.1](../CHANGELOG.md#101---2026-12-30) | 2026-12-30 | Documentation and a newer Rust. The program works the same as 1.0.0. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.0.1) |
| [1.0.0](../CHANGELOG.md#100---2026-12-30) | 2026-12-30 | The first release. It is new, and has not run for a long time on real servers yet, so start in detect mode. | [Files](https://github.com/rakitra-apps/rakitra-waf/releases/tag/v1.0.0) |

"Files" leads to the packages for each system, their checksums, and the signature. [Check a download](development/releasing.md#check-a-download) before you use it on a server.

## What a version number means

Take `1.2.3` as an example:

| Part | It goes up when |
|---|---|
| `1` | Something works in another way, and you may have to change your settings |
| `2` | There is something new. Your settings keep working |
| `3` | Something was repaired |

## Which version do I have?

```sh
sudo rakitra-waf status
```

## Install or change a version

Each way to install has its own steps:

| Installed with | Update | Install a certain version |
|---|---|---|
| Linux package | [Update](installation/linux-packages.md#update) | [Certain version](installation/linux-packages.md#install-a-certain-version) |
| Offline package | [Update](installation/offline-package.md#update) | [Certain version](installation/offline-package.md#install-a-certain-version) |
| Docker | [Update](installation/docker.md#update) | [Certain version](installation/docker.md#install-a-certain-version) |
| Kubernetes | [Update](installation/kubernetes.md#update) | [Certain version](installation/kubernetes.md#install-a-certain-version) |
| From source | [Update](installation/from-source.md#update) | [Certain version](installation/from-source.md#build-a-certain-version) |

Use the newest version if you can. Old ones do not get repairs. Read [Before an update](installation/upgrade-and-uninstall.md#before-an-update) first.

---

Previous: [Upgrade and uninstall](installation/upgrade-and-uninstall.md) · Next: [Tutorials](tutorial/README.md)
