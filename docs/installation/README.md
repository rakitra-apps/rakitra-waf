# Installation

[Rakitra WAF documentation](../README.md)

On most servers, one line is enough:

```sh
curl -fsSL https://waf.rakitra.app/install.sh | sudo sh
```

It needs an amd64 or arm64 processor. The [script](../../deploy/site/install.sh) looks at your system and does this:

| Your system | What it does |
|---|---|
| Debian 12, Ubuntu 24.04, or newer | Adds the `apt` repository and installs the package |
| Fedora, and others with `dnf` and glibc 2.36 or newer | Adds the `dnf` repository and installs the package |
| Alpine | Adds the `apk` repository and installs the package |
| Any other Linux, also older ones | Installs a program that needs no other libraries, and checks its checksum |

It does not start the service, because ports 80 and 443 may still be in use. Run it again to upgrade.

## Choose a way to install

| Your situation | Read |
|---|---|
| A server with Debian 12, Ubuntu 24.04, Fedora, Alpine, or newer | [Linux packages](linux-packages.md) |
| An older Linux, or a server without internet access | [Offline package](offline-package.md) |
| You already use Docker Compose | [Docker](docker.md) |
| A Kubernetes cluster | [Kubernetes](kubernetes.md) |
| You want to try it on your own computer, or change the code | [From source](from-source.md) |

If you are not sure, take the Linux packages. They set up a service that starts with the server.

After installing, follow [First setup](first-setup.md). Later, [Upgrade and uninstall](upgrade-and-uninstall.md) helps you.

## What the server needs

| | |
|---|---|
| Processor | x86-64 (amd64) or arm64 |
| System | Linux with systemd, or Alpine with OpenRC, for the packages |
| Memory | At most 55 MB was used in our test with 1,000 requests per second. By default, up to 256 MB more can hold request bodies while they are inspected |
| Disk | About 1 GB for the database with default settings, plus backups |

The tests ran on a virtual machine with 2 vCPUs and 4 GB of memory.

## Ports

| Port | Who connects | What for |
|---|---|---|
| 80 | Visitors | HTTP, and the check by Let's Encrypt |
| 443 | Visitors | HTTPS, and the web panel, CLI, and TUI from other computers. Those are closed until you [set it up](../configuration/server.md#remote-access) |
| 9180 | Only the server itself | Web panel |
| 9100 | Only the server itself | Metrics for Prometheus. Closed until you turn it on |
| 7443 (example) | Other servers of a cluster | Only with a [cluster](../configuration/cluster.md) |

Ports 80 and 443 must be free. If Nginx, Apache, or your application uses them now, stop it or move it to another port. For example, let your application listen on `127.0.0.1:3000`.

Your application should only be reachable through Rakitra WAF. When it also listens on a public port, attackers can go around the firewall. Let it listen on `127.0.0.1`, or close its port in the firewall of the server.

## Where files are

| Path | Content |
|---|---|
| `/usr/bin/rakitra-waf` | The program: service, CLI, and TUI in one file |
| `/etc/rakitra-waf/rakitra-waf.yaml` | Configuration |
| `/var/lib/rakitra-waf/` | Database, certificates, secrets, and backups |
| `/run/rakitra-waf/admin.sock` | Socket that the CLI and TUI use on the server |
| `/usr/share/doc/rakitra-waf/example.yaml` | Example with every setting |

---

Previous: [Concepts](../concepts.md) · Next: [Linux packages](linux-packages.md)
