# Contributing

These rules apply to every change, including changes by maintainers. They are checked by Git hooks and a script on your machine, and by CI for every release.

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Set up

```sh
git clone https://github.com/rakitra-apps/rakitra-waf.git
cd rakitra-waf
git config core.hooksPath .githooks
git switch develop
```

The second command turns on the hooks. Do it once per clone.

## Branches

We use gitflow. **Pull requests go into `develop`.** `main` is the last stop: code only gets there when it is released, from a `release/` or `hotfix/` branch. Because `main` is the default branch, GitHub suggests it as the target, so change that to `develop`. A pull request from another branch into `main` fails the check `gitflow` and cannot be merged.

| Branch | Purpose | Starts from | Merges into |
|---|---|---|---|
| `main` | Released code only. The default branch | | |
| `develop` | Work for the next release. The target of pull requests | `main` | |
| `feature/<name>` | New work | `develop` | `develop` |
| `bugfix/<name>` | A fix for something not yet released | `develop` | `develop` |
| `release/<version>` | Preparing a release: version, changelog, last fixes | `develop` | `main`, then `main` back into `develop` |
| `hotfix/<version>` | An urgent fix for a released version | `main` | `main`, then `main` back into `develop` |

Names use lowercase letters, digits, dots, and hyphens, for example `feature/geoip-upload` or `release/0.2.0`.

```
main     ●───────────────────────●──────────●──►
          \                     /          / \
           \          release/0.2.0       /   \ hotfix/0.2.1
            \                 /          /     \
develop      ●──●──●──●──●───●──────────●───────●──►
                 \       /
                  feature/geoip-upload
```

- Nobody pushes directly to `main` or `develop`. Every change arrives through a pull request.
- Merge pull requests with a merge commit. Do not squash or rebase on merge, so the branches keep a shared history.
- Never force push to `main` or `develop`.
- Delete a branch after it is merged.

- Dependabot makes branches named `dependabot/...` for newer versions of libraries. They also go into `develop`. CI does not run there, so start it by hand before you merge one: `gh workflow run ci.yml --ref <branch>`.

## Commits

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): short summary

Optional body that explains why.

Signed-off-by: Your Name <you@example.com>
```

- **Types:** `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- **Scope** is optional, for example `proxy`, `engine`, `web`, `tui`.
- The first line is at most 72 characters and does not end with a period.
- A breaking change has `!` after the type or scope: `feat(rules)!: rename threshold`.
- Only commits of Dependabot may have a longer first line.

## Developer Certificate of Origin

Sign off every commit with `git commit --signoff` (or `-s`). By doing so you state the [DCO 1.1](https://developercertificate.org/): you have the right to submit the contribution under this project's license.

## Pull requests

1. Branch from the right place (see the table), and keep the change focused on one thing.
2. Run the checks below.
3. Open a pull request into `develop` and fill in the template. Only `release/` and `hotfix/` branches go into `main`.
4. At least one other person reviews it. For `develop`, the checks below must pass on your machine. For `main`, all CI checks must pass.

```sh
sh .github/scripts/ci-local.sh
```

This runs the checks of CI on your machine, with the same tests. Commit first, because it also checks the commits. It needs [cargo-deny](https://embarkstudios.github.io/cargo-deny/). Two tests need a server, and the script says when it leaves them out:

- Set `RAKITRA_WAF_TEST_REDIS=redis://127.0.0.1:6379` when Redis or Valkey runs there.
- Set `RAKITRA_WAF_TEST_PEBBLE` to the folder with `pebble` and `pebble-challtestsrv`.

Add `--packages` to also build and try the packages with Docker. The eBPF test only runs on Linux, so only CI runs it, see [ebpf/README.md](ebpf/README.md).

CI on GitHub only runs for releases and hotfixes, apart from two weekly [security checks](docs/development/testing.md#all-checks-at-once): on pull requests into `main`, on `main` itself, and on version tags that a person pushes. For a change that your machine cannot check, such as eBPF or packages, start it by hand: `gh workflow run ci.yml --ref <branch>`.

Releases are described in [docs/development/releasing.md](docs/development/releasing.md).

## Code and documentation

- Code, comments, documentation, the command line, and the TUI are in English. Use short, plain sentences.
- Texts of the web panel are written in English in the code, inside `t()`, and translated in `web/src/lib/languages/`. Words of reports are in `crates/rakitra-control/src/report/words/`.
- Every source file starts with `SPDX-License-Identifier: AGPL-3.0-only`.
- A change in behavior comes with a test. Update `xtask/features.toml` when a feature's status changes, and add a line to `CHANGELOG.md` when users will notice the change.
- Code from other projects may only be used if its license is compatible with AGPL-3.0.
- When an answer in `.bestpractices.json` is no longer true, change it there and on [bestpractices.dev](https://www.bestpractices.dev/projects/19031).
- A new license of a library has to fit the AGPL-3.0. Add it to both `deny.toml` and `about.toml`.
- After changing the API, run `UPDATE_OPENAPI=1 cargo test -p rakitra-control`, then `pnpm api` in `web/`.

## Repository settings for maintainers

Git hooks can be skipped, so the rules are also enforced on GitHub. Set this up once under **Settings › Branches** (or **Rules**) for both `main` and `develop`:

- Require a pull request with at least one approval.
- For `main` only, require the status checks of the CI workflow: `gitflow`, `lint`, `test`, `ebpf`, `web`, `website`, `dependencies`, `packages`, `static`, `install`, and `release-check` (matrix jobs appear once per system). Do not require them for `develop`: CI does not run there, so its pull requests could never be merged.
- Block force pushes and deletions.

Under **Settings › General**, allow merge commits only, and set `main` as the default branch. GitHub shows it to visitors, reads the settings of Dependabot and the issue forms from it, and runs the weekly checks on it, so a change to those files works after it reaches `main`. Dependabot opens security updates against `main` too: change their target to `develop`.

Under **Settings › General › Features**, keep Discussions on. Under **Social preview**, upload [`.github/social-preview.png`](.github/social-preview.png).

Under **Settings › Advanced Security**, turn on private vulnerability reporting, Dependabot alerts and security updates, secret scanning, and push protection.
