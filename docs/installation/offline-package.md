# Offline package

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

One archive with a program that needs no other libraries. It works on Linux with systemd, also with an old glibc, and downloads nothing during installation.

## Step 1: get the archive

On a computer with internet access, open the [releases page](https://github.com/rakitra-apps/rakitra-waf/releases) and download the file that ends with `linux-x86_64-musl.tar.gz`, or `linux-aarch64-musl.tar.gz` for a server with an ARM processor. [Check the download](../development/releasing.md#check-a-download).

To build it yourself, you need Docker and the code. The result is in `dist/offline`:

```sh
docker build -f deploy/docker/Dockerfile --target offline --output dist/offline .
```

## Step 2: copy it to the server

Use `scp`, or a USB stick when the server has no network.

## Step 3: install it

```sh
tar -xzf rakitra-waf-*-musl.tar.gz
cd rakitra-waf-*-musl
sudo ./install.sh
```

The script puts the program, the service, and a first configuration file in the same places as the [packages](README.md#where-files-are).

## Step 4: start the service

Make sure that ports 80 and 443 are free, as in [Linux packages, step 3](linux-packages.md#step-3-free-the-ports). Then:

```sh
sudo systemctl enable --now rakitra-waf
sudo rakitra-waf status
```

Go on with [First setup](first-setup.md).

## Update

Read [Before an update](upgrade-and-uninstall.md#before-an-update) first. Then get the newest archive as in step 1, copy it to the server, and run the same script:

```sh
tar -xzf rakitra-waf-1.3.0-linux-x86_64-musl.tar.gz
cd rakitra-waf-1.3.0-linux-x86_64-musl
sudo ./install.sh
sudo rakitra-waf status
```

The service restarts by itself when it runs. Your configuration and data stay.

## Install a certain version

Every version in the [list of releases](../releases.md) has its own archive. Download it on a computer with internet access:

```sh
VERSION=1.1.0
FILES="https://github.com/rakitra-apps/rakitra-waf/releases/download/v$VERSION"
curl -fsSLO "$FILES/rakitra-waf-$VERSION-linux-x86_64-musl.tar.gz" -fsSLO "$FILES/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
```

For a server with an ARM processor, write `aarch64` instead of `x86_64`. Then go on with step 2. The script installs exactly this version, also when a newer one is there. Before you go back, read [Go back to an old version](upgrade-and-uninstall.md#go-back-to-an-old-version).

## All options of the script

| Command | What it does |
|---|---|
| `sudo ./install.sh` | Installs, or upgrades when it is already installed |
| `sudo ./install.sh remove` | Removes the program. Configuration and data stay |
| `sudo ./install.sh purge` | Removes the program, configuration, and all data. This cannot be undone |

## What does not work without internet

| Function | What to do instead |
|---|---|
| Certificates from Let's Encrypt | Use [your own certificate](first-setup.md#your-own-certificate) |
| Looking for updates | [Upload a signed package](../tutorial/cli/updates.md#update-upload), or run `install.sh` of a newer archive |
| Threat feeds and patch packages by address | Host them on a server inside your network |
| Telegram, Discord, and the AI Advisor | A webhook or syslog server inside your network works |

---

Previous: [Linux packages](linux-packages.md) · Next: [Docker](docker.md)
