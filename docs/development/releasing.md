# Releasing

[Rakitra WAF documentation](../README.md) › [Development](README.md)

For maintainers. When a branch `release/X.Y.Z` is merged into `main`, workflows make the tag `vX.Y.Z`, build the packages, and publish them. The [branch rules](../../CONTRIBUTING.md#branches) explain why.

> [!NOTE]
> Signing can be tried without a release: start CI by hand with `gh workflow run ci.yml --ref <branch>`, and look at the job `signing`.

## Make the release key once

Servers only install updates that are signed with this key.

```sh
cargo xtask release-key ~/rakitra-release-key
```

| File | What to do with it |
|---|---|
| `release.key` | The private key. Keep it off the servers and out of the repository, with a copy in a safe place. Whoever has it can sign updates |
| `release.pub` | The public key. In the settings of the GitHub repository, add an Actions variable named `RAKITRA_WAF_RELEASE_KEY` with its contents |

The public key is built into the program. A program that was built without it cannot check updates.

## Make the keys of the package repositories once

`apt`, `dnf`, and `apk` only trust lists that are signed. These are other keys than the release key, because the workflow `publish` needs them. Make them in a folder outside of the repository, and keep a copy in a safe place:

```sh
export GNUPGHOME="$(mktemp -d)"
gpg --batch --passphrase '' --quick-generate-key "Rakitra WAF packages" rsa4096 sign never
gpg --armor --export-secret-keys > repository.key
openssl genrsa -out apk.key 4096
```

In the settings of the GitHub repository, add two Actions secrets: `RAKITRA_WAF_REPOSITORY_KEY` with the contents of `repository.key`, and `RAKITRA_WAF_APK_KEY` with the contents of `apk.key`. When a key changes, people have to run the install script again.

## Set up the website once

`https://waf.rakitra.app` is GitHub Pages of this repository. It has the [landing page and the documentation](website.md), the install script, and the package repositories. The workflow `publish` makes it.

1. In the settings of the repository, under Pages, choose "GitHub Actions" as the source, and enter `waf.rakitra.app` as the custom domain. Do this before the DNS record, so that nobody else on GitHub can take the domain.
2. Under Environments, open `github-pages` and add a deployment rule for tags with the name `v*`. The workflow runs from the tag of a release, and GitHub only allows the default branch at first.
3. At the DNS provider, add a `CNAME` record from `waf` to `rakitra-apps.github.io`. With Cloudflare, choose "DNS only", so that GitHub can get a certificate.
4. When GitHub has the certificate, turn on "Enforce HTTPS".
5. After the first release, make the packages `rakitra-waf` and `charts/rakitra-waf` public in the settings of the packages of the organization.

## Make a release

This example releases version 0.2.0.

1. Make a branch from `develop`:

   ```sh
   git switch -c release/0.2.0 develop
   ```

2. Set `version = "0.2.0"` in `Cargo.toml`, and write the API description again with `UPDATE_OPENAPI=1 cargo test -p rakitra-control openapi`. Step 3 finds other files that still have the old version. In `CHANGELOG.md`, move the lines under `Unreleased` to a heading for the new version, such as `## [0.2.0] - 2027-01-31`. This text becomes the release notes. See them first with `sh .github/scripts/release-notes.sh 0.2.0`.
3. Check that the features are ready for it, and that every file has the same version of the program and of Rust:

   ```sh
   cargo xtask release-check --as-version 0.2.0
   ```

   Version 1.0.0 is refused as long as any item in `xtask/features.toml` is unfinished.
4. Open a pull request into `main`. **Merge it when every check has passed. This publishes the release**, and people can install it right away.
5. Merge the pull request from `main` into `develop` that the workflow `tag` opens, so both have the same version.

Everything else happens by itself:

| Workflow | What it does |
|---|---|
| `tag` | Makes the tag `v0.2.0` on `main`, but only when CI has passed for the release branch and `main` has no other changes. Then it starts `release` |
| `release` | Builds the packages for Intel, AMD, and ARM, signs their checksums, and pushes the image to `ghcr.io/rakitra-apps/rakitra-waf`, under the version. It collects the files in a draft release with the notes of this version, checks that the draft is complete, and publishes it. A version such as `0.2.0-rc.1` is marked as a pre-release |
| `publish` | Makes the website with the package repositories, moves the tag `latest` of the image, and pushes the Helm chart. They have the newest stable version, or the newest pre-release as long as there is no stable one |

When a workflow fails, GitHub sends you an email, and nothing after that step happens. Look at the reason, then choose "Re-run failed jobs". The draft is not published before every file is there.

The workflow `release` stops when the tag is not on `main`, differs from the version in `Cargo.toml`, when `CHANGELOG.md` has no text for the version, or when the variable with the release key is missing.

When the workflow `tag` cannot make the tag, for example because `main` got another change, wait until CI has passed on `main`, and make it by hand. This starts `release` too:

```sh
git switch main && git pull
git tag -a v0.2.0 -m "v0.2.0"
git push origin v0.2.0
```

GitHub only lets the workflow open the pull request into `develop` when "Allow GitHub Actions to create and approve pull requests" is on, in the settings of the organization and the repository under Actions, General. Otherwise the workflow shows a warning with a link to open it by hand.

Two pages outside of the repository repeat facts from it. Look at them after a release, and when you change one of these facts:

| Page | Has to match |
|---|---|
| [Best Practices badge](https://www.bestpractices.dev/projects/19031) | [`.bestpractices.json`](../../.bestpractices.json) |
| [GitHub Sponsors](https://github.com/sponsors/ibnusurkati) | [SPONSORS.md](../../SPONSORS.md): what the money is for |

For an urgent fix, do the same with a branch `hotfix/0.2.1` that starts from `main`.

## Make a signed update package

This is for servers that are already installed and use [`rakitra-waf update`](../tutorial/cli/updates.md).

1. Build the program with the public key inside:

   ```sh
   RAKITRA_WAF_RELEASE_KEY="$(cat ~/rakitra-release-key/release.pub)" \
     cargo build --release -p rakitra-waf
   ```

2. Make the package:

   ```sh
   cargo xtask package target/release/rakitra-waf --version 0.2.0 --target linux-x86_64 \
     --notes NOTES.md --key ~/rakitra-release-key/release.key --out releases/
   ```

3. Put the contents of `releases/` on a web server, and give its address to the servers as [`update.url`](../configuration/server.md#update).

| Option | Meaning |
|---|---|
| `--version` | Has to be the version of the program that you package |
| `--target` | The system it is for: `linux-x86_64` or `linux-aarch64`. For the static program from the offline package, add `-musl`, such as `linux-x86_64-musl` |
| `--notes` | A file with the release notes, which people see before they install. Optional |
| `--key` | The private key |
| `--out` | The folder for the result |

## Check a download

People who download a release can check that it was made by the workflow of this repository and was not changed. They need [cosign](https://docs.sigstore.dev/) and the files `SHA256SUMS` and `SHA256SUMS.sigstore.json` from the release:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/rakitra-apps/rakitra-waf/\.github/workflows/release\.yml@refs/tags/v' \
  SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The first command checks who signed the list. The second compares your files with it.

For the image, with the version that you use:

```sh
cosign verify ghcr.io/rakitra-apps/rakitra-waf:VERSION \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/rakitra-apps/rakitra-waf/\.github/workflows/release\.yml@refs/tags/v'
```

---

Previous: [Website](website.md) · Next: [Troubleshooting](../troubleshooting.md)
