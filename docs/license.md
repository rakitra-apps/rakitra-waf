# License

[Rakitra WAF documentation](README.md)

Rakitra WAF is free software under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). The full text is in [LICENSE](../LICENSE), and that text is what counts. This page explains it in simple words and is not legal advice.

## What you may do

- Use it for anything, also in a company and to earn money.
- Install it on as many servers as you like.
- Read and change the code.
- Share it, changed or not.

You do not pay anything, and there is no paid version with more functions.

## What you must do

You only have duties when you share the program or let other people use a changed version over a network.

| What you do | What you must do |
|---|---|
| Use it on your own server, unchanged | Nothing |
| Change it and use it only yourself | Nothing |
| Change it and let other people use your version over a network | Offer those people the source code of your version, under the same license |
| Give a copy to someone else, for example inside a product | Include the license and the source code, or a written offer for it, under the same license |

## Does my website become open source?

No. Rakitra WAF is a separate program that passes requests on to your application. Your application, your configuration files, and your data stay yours.

## No warranty

The program comes without any warranty. The authors are not liable for damage, such as an attack that was not recognized.

## Parts made by others

The program contains work by other people, with licenses that can be combined with the AGPL.

| Part | License | Used for |
|---|---|---|
| Inter and IBM Plex Mono | SIL Open Font License 1.1 | Letters in the web panel |
| Noto Sans and Noto Sans SC | SIL Open Font License 1.1 | Letters in PDF reports. The texts are next to the [fonts](../crates/rakitra-control/src/report/fonts) |
| Logos of DNS providers, from [SVG Logos](https://github.com/gilbarbara/logos), [Simple Icons](https://simpleicons.org), and [Lobe Icons](https://github.com/lobehub/lobe-icons) | CC0 1.0, and MIT for Tencent Cloud | To recognize a provider in the web panel. The names and logos are trademarks of their owners, who have no part in Rakitra WAF |
| World map from Natural Earth | Public domain | Map on the home page of the panel |
| Rust libraries | Apache-2.0, MIT, BSD, ISC, and similar | [deny.toml](../deny.toml) lists the licenses that are allowed, and `Cargo.lock` lists the libraries |
| JavaScript libraries and Tailwind CSS | MIT and ISC | Web panel |

The full license texts are in the file `THIRD-PARTY-LICENSES.txt`, which comes with every way to install:

| Installed with | Where it is |
|---|---|
| `.deb`, or the offline package | `/usr/share/doc/rakitra-waf/` |
| `.rpm` | `/usr/share/licenses/rakitra-waf/` |
| Docker image | `/usr/share/doc/rakitra-waf/` |

The build makes this file with [licenses.sh](../deploy/package/licenses.sh), so it always fits the version. It stops when a library has a license that is not allowed.

These things are not included, because their licenses or terms differ. You download them yourself when you need them:

- GeoIP databases for countries and networks
- The OWASP Core Rule Set
- The test sets that were used for the measurements

## Contributing code

Code that you send in is published under the same license. [CONTRIBUTING.md](../CONTRIBUTING.md) explains how.

---

Previous: [Troubleshooting](troubleshooting.md)
