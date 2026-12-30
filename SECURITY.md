# Security policy

Thank you for helping to keep Rakitra WAF and the applications behind it safe.

## Report a vulnerability

**Do not open a public issue, discussion, or pull request.** Report it in private: open the [Security tab](https://github.com/rakitra-apps/rakitra-waf/security) and choose **Report a vulnerability**. Only the maintainers can read it.

Please include:

- The version, from `rakitra-waf --version`, and how it was installed
- Your configuration, with secrets removed
- The request that triggers the problem, or the steps to repeat it
- What an attacker gains from it

Test only on systems that are yours, or where you have permission.

## What happens next

These are our goals. We are a small team, and we will tell you when we need more time.

| Step | Goal |
|---|---|
| We confirm that we received your report | Within 6 working days |
| We tell you whether we could repeat it, and how serious we think it is | Within 20 working days |
| We keep you informed | At least every 4 weeks |
| We publish a fix | As soon as we can, and within 90 days |

We agree with you on a date to make it public, normally when a fixed version is available. We then publish a [security advisory](https://github.com/rakitra-apps/rakitra-waf/security/advisories), request a CVE when it fits, and name you if you want that. If a problem is already being used in attacks, we may publish sooner. There is no bug bounty.

## Supported versions

| Version | Security fixes |
|---|---|
| The newest release | Yes |
| Older releases | No, please upgrade |

Version 1.0 is new. There has been no outside security audit.

## What counts

| Report in private | Open a normal [issue](https://github.com/rakitra-apps/rakitra-waf/issues) |
|---|---|
| A request that gets past the detection (a bypass) | A normal request that is blocked by mistake |
| Getting into the panel, the API, or a protected application without permission | A crash that a visitor cannot cause |
| Seeing or changing data that your role does not allow | A missing feature, or a setting that is hard to understand |
| Secrets or personal data that are stored or sent without a mask | |
| A visitor who can crash the service or make it very slow | |
| A problem in the packages, the update signatures, or the release process | |

These do not count:

- Attacks that already need `root` or an admin account
- Limits that are written down under [Known limits](docs/development/architecture.md#known-limits)
- Problems in a library that cannot be reached through Rakitra WAF. Report those to the library
- Results of a scanner without an explanation of how they can be used

## How we work

The project has the [OpenSSF Best Practices](https://www.bestpractices.dev/projects/19031) badge, and the [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/rakitra-apps/rakitra-waf) measures it every week.

## Check what you download

Releases have a signed list of checksums and a list of components (SBOM). [How to check a download](docs/development/releasing.md#check-a-download).
