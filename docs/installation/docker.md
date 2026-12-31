# Docker

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

The Docker image has only the program, without a shell or a C library. The download is about 25 MB. It runs as a normal user (uid 65532) with a read-only file system. The same setup works with Podman.

The image is `ghcr.io/rakitra-apps/rakitra-waf`, for amd64 and arm64. `latest` is the newest version. On a server, use [a certain version](#install-a-certain-version), so that you decide when to update.

## Step 1: get the Compose file

In a new folder, you do not need the rest of the code:

```sh
base=https://raw.githubusercontent.com/rakitra-apps/rakitra-waf/HEAD
curl -fsSL -o compose.yaml "$base/deploy/docker/compose.yaml"
curl -fsSL -o rakitra-waf.yaml "$base/examples/rakitra-waf.yaml"
```

## Step 2: write the configuration

Open `rakitra-waf.yaml` in an editor and change the application at `apps`:

```yaml
apps:
  - name: shop
    domains: [shop.example.com]
    upstreams: ["shop-app:3000"]
    mode: detect
```

Inside a container, `127.0.0.1` means the container itself, so it cannot be the address of your application. Use one of these:

| Where your application runs | Upstream |
|---|---|
| In the same Compose project | The service name, e.g. `shop-app:3000` |
| On another computer | Its address, e.g. `10.0.0.12:3000` |
| On the same computer, outside Docker | `host.docker.internal:3000`. On Linux, also add `extra_hosts: ["host.docker.internal:host-gateway"]` to the service in `compose.yaml` |

Leave the ports in the file at 8080 and 8443. Compose connects them to ports 80 and 443 of the computer. For HTTPS, remove the `#` in front of `listen_tls`.

With Podman without root, write `[::]` instead of `0.0.0.0` in `listen` and `listen_tls`, such as `listen: ["[::]:8080"]`. That accepts IPv4 and IPv6. Podman passes IPv6 on as it is, so with `0.0.0.0` visitors with IPv6 lose their connection.

## Step 3: start it

```sh
docker compose up --detach
docker compose exec rakitra-waf rakitra-waf status
```

## Step 4: use the CLI and TUI

Put `docker compose exec rakitra-waf` in front of each command:

```sh
docker compose exec rakitra-waf rakitra-waf init
docker compose exec rakitra-waf rakitra-waf events list
docker compose exec rakitra-waf rakitra-waf tui
```

Times are in UTC inside the container. Add `--time-zone Asia/Jakarta` after `rakitra-waf` to see your own time.

## Change the configuration

The configuration file is mounted read-only. Commands and panel buttons that change it, such as `app add`, fail. Edit the file on the computer instead:

1. Change `rakitra-waf.yaml` in an editor.
2. Check it: `docker compose exec rakitra-waf rakitra-waf config check`
3. Use it: `docker compose exec rakitra-waf rakitra-waf reload`

Some editors replace the file instead of changing it, and the container then still sees the old one. If `reload` does not pick up your change, run `docker compose restart`.

Exceptions, deny lists, users, and tokens are in the database, so those commands work as usual.

## Open the web panel

The panel only accepts connections from inside the container. To open it from your browser:

1. Add remote access to the configuration file:

   ```yaml
   admin:
     remote:
       listen: 0.0.0.0:8443
       names: [waf.example.com]
       allow: [203.0.113.0/24]
   ```

   `listen` is the same address as in `proxy.listen_tls`, so no other port is needed.

2. Run `docker compose exec rakitra-waf rakitra-waf reload`.
3. Open `https://waf.example.com`. The browser warns about the certificate unless you use Let's Encrypt with [`acme: true`](../configuration/server.md#remote-access) or your own.

Docker can hide the address of the visitor. Test from a computer that is not in `allow` that it cannot connect.

## Data

The volume `data` holds the database, certificates, and secrets. `docker compose down` keeps it. `docker compose down --volumes` deletes it.

To run your own code instead, build the image in the repository with `docker build -f deploy/docker/Dockerfile -t rakitra-waf .`, and use `image: rakitra-waf`.

The `update` commands do not work in a container, because its file system is read-only.

## Update

Read [Before an update](upgrade-and-uninstall.md#before-an-update) first. If `compose.yaml` names a version, change it to the new one, such as `rakitra-waf:1.3.0`. Then:

```sh
docker compose pull
docker compose up --detach
docker compose exec rakitra-waf rakitra-waf status
```

Compose replaces the container, so visitors cannot reach your site for a moment. The data stays in the volume.

## Install a certain version

Every version in the [list of releases](../releases.md) has an image with its number, without the `v`. Set it in `compose.yaml`:

```sh
VERSION=1.1.0
sed -i "s|apps/rakitra-waf:.*|apps/rakitra-waf:$VERSION|" compose.yaml
grep image: compose.yaml
```

The second command shows `ghcr.io/rakitra-apps/rakitra-waf:1.1.0`. Then run the commands from [Update](#update). Compose stays on this version until you change it. Before you go back, read [Go back to an old version](upgrade-and-uninstall.md#go-back-to-an-old-version).

## Logs

```sh
docker compose logs --follow rakitra-waf
```

---

Previous: [Offline package](offline-package.md) · Next: [Kubernetes](kubernetes.md)
