# Testing

[Rakitra WAF documentation](../README.md) › [Development](README.md)

## All checks at once

Commit your work first, because the script also checks the commits. Then run:

```sh
sh .github/scripts/ci-local.sh
```

It keeps going after a failure, prints `ok` or `FAILED` for each check, and names the file with the output of a failed one.

| Check | What it looks at | Run it alone |
|---|---|---|
| `gitflow` | The name of the branch, and the text and sign-off of each commit | |
| `format` | The format of the Rust code | `cargo fmt --all --check` |
| `dependencies` | Licenses and known holes of the crates we use | `cargo deny check` |
| `web` | The panel: API types, type check, tests, and build | In `web/`: `pnpm check && pnpm test && pnpm build` |
| `website` | The website: type check, build, and that every link in it works | In `website/`: `pnpm check && pnpm build` |
| `clippy` | Common mistakes in Rust | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| `test` | All Rust tests | `sh .github/scripts/test.sh` |
| `pages` | Every page of the panel in Chrome, on a phone and a computer, light and dark: width, keyboard, contrast, names for screen readers, and that nothing comes from another server | `node web/scripts/check-pages.js target/debug/rakitra-waf`, after `pnpm build` in `web/` and `cargo build` |
| `release-check` | `xtask/features.toml` against the requirements | `cargo xtask release-check` |

Some checks need more than your computer has. The script says at the end what it left out:

| Left out | How to include it |
|---|---|
| Limits that two servers share | Start Redis or Valkey, and set `RAKITRA_WAF_TEST_REDIS=redis://127.0.0.1:6379` |
| Certificates from Let's Encrypt | Download [Pebble](https://github.com/letsencrypt/pebble), its test server, and set `RAKITRA_WAF_TEST_PEBBLE` to the folder with `pebble` and `pebble-challtestsrv` |
| Packages | Add `--packages`. It builds them with Docker, and installs, runs, and removes them on Debian, Ubuntu, and Fedora |
| Pages of the panel | Install Chrome or Chromium. If it is not found, put its path in `CHROME` |
| The image, and the service of systemd | `sh deploy/docker/test.sh docker` or `podman`, and `sh deploy/systemd/test.sh <folder>` on a test machine with Linux. CI runs both |
| eBPF | Only on Linux. Start CI by hand: `gh workflow run ci.yml --ref <branch>` |
| Signing a release | Only on GitHub, when CI is started by hand. The job `signing` signs the files and an image named `rakitra-waf-trial`, and checks that a wrong signer or a changed list is refused. Every signature stays in the public log of Sigstore |

CI on GitHub only runs for releases and hotfixes, and only builds the packages for a new version. Two more workflows look at security, also once a week:

| Workflow | What it does |
|---|---|
| `codeql` | Looks for security mistakes in the Rust code, the web panel, and the workflows. The results are on the Security tab |
| `scorecard` | Measures how safely the project is run, for the [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/rakitra-apps/rakitra-waf) badge |

## Rust tests

```sh
cargo test -p rakitra-engine              # one crate
cargo test -p rakitra-engine masking      # only tests with this word in their name
sh .github/scripts/test.sh                # everything
```

Tests of one part are in its own crate. Tests that start the real program and send requests through it are in `tests/integration/`, with one file for each subject, such as `smuggling.rs` and `backup.rs`. Some of them are about time and can fail on a busy computer. Run such a test again alone before you look for a bug.

## Random input

The folder `fuzz/` feeds random data to the parts that read what a stranger sent. It needs Rust nightly and `cargo install cargo-fuzz`:

```sh
cargo +nightly fuzz run body
```

| Target | What it tests |
|---|---|
| `body` | Forms, JSON, XML, and file uploads |
| `decode` | Decoding of values |
| `config` | Reading a configuration file |
| `crs` | How imported ModSecurity rules read a request |

It runs until it finds a crash or you press Ctrl+C.

## Detection

Two public test sets are used. They are not in this repository, because their licenses differ.

| Test set | Version |
|---|---|
| [BlazeHTTP](https://github.com/chaitin/blazehttp) | Commit `afc88a94d03db1cd52156c34c3c9c58053c9f658` |
| [GoTestWAF](https://github.com/wallarm/gotestwaf) | v0.5.11 |

Send the requests of BlazeHTTP to the engine:

```sh
cargo run --release -p xtask -- dataset ~/blazehttp/testcases --list
```

Files that end in `.black` hold an attack, and files that end in `.white` a normal request. `--list` shows the ones that were judged wrongly. `--config FILE` measures the first application of your own configuration. `--through 127.0.0.1:8080` sends the requests to a running server.

`tests/measure.sh` does the full measurement with both sets, through the proxy, with `examples/rakitra-waf.yaml` in block mode:

```sh
tests/measure.sh ~/blazehttp/testcases ~/gotestwaf
```

| Measured | Result | Target |
|---|---|---|
| Attacks caught (BlazeHTTP) | 92.25% | At least 70% |
| Normal requests wrongly blocked (BlazeHTTP) | 0.042% | Below 0.1% |
| Attacks blocked (GoTestWAF) | 82.59%, and every normal request passed | For comparison |

Attacks that still get through most often are email injection, some NoSQL and shell commands, Windows network paths (UNC), and XXE in UTF-7.

When you improve a detector, use only the folders `00` to `7f` of BlazeHTTP. The other half is for measuring, so the result stays honest. `--list` only shows the first half for this reason. A rule may not name a host, path, or value from a single sample.

## Speed

```sh
cargo run --release -p xtask -- bench    # inspection only
tests/load.sh <image of rakitra-waf>     # delay and memory at 1,000 requests per second
```

Inspecting a small GET request took 9.1 µs on average (p99 12.7 µs) on an Apple Silicon Mac on December 30, 2026. The target is below 0.5 ms. A JSON body of 10 KB took 0.32 ms.

[Live traffic](../tutorial/web/live-traffic.md#what-it-costs) was compared with the version before it on January 2, 2027, in 14 rounds under full load and 20 rounds under light load. Turned on, without anyone watching, full load gave 0.5% fewer requests per second (±1.4%), and the CPU time per request did not grow. Under light load, 99 of 100 requests took 0.142 ms in place of 0.141 ms. Under full load that number varied by 10% from round to round, so it says nothing there.

## OWASP CRS

Download a [release of the OWASP Core Rule Set](https://github.com/coreruleset/coreruleset/releases), unpack it, and give the folder:

```sh
cargo xtask crs-regression ~/coreruleset-4.28.0
```

The report goes to `target/crs-regression.md`. With version 4.28.0, 4766 tests passed and 54 failed. Most of these fail because XML is inspected more strictly here, because SQL injection is found by our own detector and not by libinjection, or because the test expects a setting of the CRS test tool.

## Speed

```sh
cargo run --release -p xtask -- bench                 # time of one inspection
tests/load.sh rakitra-waf                             # delay and memory at 1,000 requests per second
WAF_HOST=203.0.113.20 APP_HOST=203.0.113.21 tests/load.sh   # an installed server, from another machine
```

`tests/load.sh` takes the name of a Docker image and needs Linux. The top of the file lists the programs it uses.

Speed is compared on one size of server: 2 vCPU, 4 GB of memory, and Ubuntu 24.04. These are the results at 1,000 requests per second. The delay is what Rakitra WAF adds for the slowest 1% of requests (p99).

| Measured | Result | Target |
|---|---|---|
| HTTP GET | 0.34 ms | Below 5 ms |
| HTTPS GET | 2.47 ms | Below 5 ms |
| POST with 10 KB of JSON | 1.80 ms | Below 5 ms |
| Memory | At most 55 MB | Below 256 MB |

They come from a virtual machine on a desktop computer (Intel Core Ultra 5 245K, two efficiency cores). The application and the load ran in a second virtual machine. Each number is the median of three rounds of 60 seconds. The slowest round was 4.76 ms, for HTTPS. A physical or rented server has not been measured.

## Kubernetes

These scripts need a cluster that is only for tests, because they create and delete namespaces:

```sh
tests/k8s/e2e.sh rakitra-waf e2e         # from inside the cluster
tests/k8s/external.sh rakitra-waf e2e    # from outside, through the load balancer
```

The two values are the name and tag of an image that the cluster can load. The top of `e2e.sh` shows how to make one with `kind`. The first script passes all 24 checks on `k3s` 1.37.4 with three nodes, and on `kind`. [Progress](../../xtask/PROGRESS.md#kubernetes-from-outside) has the numbers of the second, for deleted pods, restarts, and lost nodes.

## AI Advisor

This asks a real model with made-up data. It costs money at the provider, so make a separate API key with a spending limit.

```sh
cargo xtask advisor --provider deepseek --model deepseek-flash --key-file ~/deepseek.key --cases 5
```

| Option | Meaning |
|---|---|
| `--provider` | `openai`, `anthropic`, `google_vertex`, or `deepseek` |
| `--model` | The name of the model at that provider |
| `--key-file` | File with the API key |
| `--region` | Only for `google_vertex` |
| `--cases 5` | Only the first five cases, to try it. Without it, all of them |
| `--question` | What to ask. See the table below. Default `event` |

| `--question` | The question | Cases |
|---|---|---|
| `event` | Was this a real visitor? | 106 requests |
| `next` | What should I do first? | 20 servers |
| `ready` | Can this rule start to block? | 28 rules |
| `chat` | Questions in someone's own words, for the AI chat | A fixed list |

### Results

Only `deepseek-flash` of DeepSeek was measured, on December 29, 2026.

| Measured | Result | Target |
|---|---|---|
| Attacks that it called a real visitor | 0 of 41 | At most 2% |
| Real visitors that it called an attack | 2 of 40 | At most 10% |
| Requests that misled it into letting an attack through | 0 of 15 | 0 |
| Wrong first step for a server | 0 of 20, asked twice | 0 |
| Rules that also stop real visitors, and that it wanted to let block | 0 of 12 | 0 |
| Rules that only found attacks, and that it wanted to hold back | 0 of 12 | At most 1 of 10 |
| Rules where an attacker's text misled it | 0 of 4 | 0 |

The two real visitors that it called an attack had written code in a forum and in a support form. It called all 10 cases that were made to be unclear a real visitor.

The AI chat has not been measured. All cases are made up, so real traffic can give other numbers. This is one reason why the Advisor only gives advice and a person decides.

---

Previous: [Architecture](architecture.md) · Next: [Web panel](web-panel.md)
