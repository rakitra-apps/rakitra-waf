# Development

[Rakitra WAF documentation](../README.md)

For people who want to change the code. If you only want to run it, start with [From source](../installation/from-source.md).

| I want to | Read |
|---|---|
| Know how a request travels through the code, and which part does what | [Architecture](architecture.md) |
| Run the tests, and measure detection and speed | [Testing](testing.md) |
| Change the web panel, a translation, or the API | [Web panel](web-panel.md) |
| Change the landing page, or how the documentation looks on the web | [Website](website.md) |
| Publish a new version | [Releasing](releasing.md) |
| Know the rules for branches, commits, and pull requests | [CONTRIBUTING.md](../../CONTRIBUTING.md) |

## Set up your computer

Install the [tools for building from source](../installation/from-source.md#what-you-need). Then get the code, turn on the Git hooks, and go to the branch for new work:

```sh
git clone https://github.com/rakitra-apps/rakitra-waf.git
cd rakitra-waf
git config core.hooksPath .githooks
git switch develop
```

The hooks check the name of your branch and the text of each commit, and stop a push straight to `main` or `develop`.

You also need [cargo-deny](https://embarkstudios.github.io/cargo-deny/) for the check before a push, and Docker to build packages.

## Run it while you work

Build the panel once, because it becomes part of the program. Then make a [test configuration](../installation/from-source.md#step-2-make-a-test-configuration) and start the server:

```sh
cd web && pnpm install && pnpm build && cd ..
cargo run -p rakitra-waf -- run --config dev-run/rakitra-waf.yaml
```

In a second terminal, use the CLI from the same source:

```sh
export RAKITRA_WAF_SOCKET=dev-run/admin.sock
cargo run -p rakitra-waf -- events list
```

`dev-run/` is ignored by Git. Delete it to start again with an empty database.

If nothing listens on `127.0.0.1:3000`, normal requests get status 502. This program answers `200` to everything:

```sh
cargo xtask upstream 127.0.0.1:3000
```

## Make a change

1. Make a branch from `develop`: `git switch -c feature/my-change develop`.
2. Change the code, and add a test for the new behavior.
3. Add a line to `CHANGELOG.md` if users will notice it. Update `xtask/features.toml` if the status of a feature changes.
4. Commit with a sign-off: `git commit --signoff -m "feat(proxy): add ..."`.
5. Run `sh .github/scripts/ci-local.sh`. [Testing](testing.md#all-checks-at-once) explains the result.
6. Open a pull request into `develop`.

[CONTRIBUTING.md](../../CONTRIBUTING.md) has all rules.

## Folders

| Folder | What is in it |
|---|---|
| `crates/` | The Rust code. [What each crate does](architecture.md#crates) |
| `web/` | The web panel |
| `website/` | The [website](website.md): the landing page, and the documentation made from `docs/` |
| `tests/` | Tests that start the real program, and scripts that measure it |
| `fuzz/` | Tests with random input |
| `ebpf/` | The program for the Linux kernel, with its own [README](../../ebpf/README.md) |
| `deploy/` | Docker, Linux packages, systemd, and the Helm chart |
| `examples/` | The example configuration, and an example plugin |
| `xtask/` | Tools for developers, the [requirements](../../xtask/BUSINESS-REQUIREMENTS.md), and the [progress](../../xtask/PROGRESS.md) |
| `docs/` | This documentation, for GitHub and for the website |

## Developer tools

`cargo xtask <task>` runs a tool from the folder `xtask/`. `cargo xtask <task> --help` shows its options.

| Task | What it does | More |
|---|---|---|
| `release-check` | Compares `xtask/features.toml` with the requirements | [Releasing](releasing.md) |
| `dataset` | Measures how many attacks are caught, and how many normal requests are blocked | [Testing](testing.md#detection) |
| `bench` | Measures the time of one inspection | [Testing](testing.md#speed) |
| `upstream` | An application that answers `200` to everything | |
| `crs-regression` | Runs the tests of the OWASP Core Rule Set | [Testing](testing.md#owasp-crs) |
| `advisor` | Measures a model for the AI Advisor. This costs money | [Testing](testing.md#ai-advisor) |
| `sign-patches` | Signs a package of virtual patches for a feed | [Rules](../configuration/rules.md#feeds) |
| `release-key` | Makes the keys that sign updates | [Releasing](releasing.md#make-the-release-key-once) |
| `package` | Makes a signed update package | [Releasing](releasing.md#make-a-signed-update-package) |

---

Previous: [API: server](../api/server.md) · Next: [Architecture](architecture.md)
