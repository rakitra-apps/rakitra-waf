# Kubernetes

[Rakitra WAF documentation](../README.md) › [Installation](README.md)

A Helm chart installs Rakitra WAF in a cluster. It was tested on `kind` and on `k3s` with MetalLB, not yet at a cloud provider. Kubernetes 1.30 or newer is best.

## Choose how it runs

| Way | What it does | Good for |
|---|---|---|
| Gateway | Runs on its own in front of your services. You list the applications in the values | A few applications |
| Ingress controller | Reads `Ingress` objects and makes an application of each | Many applications, managed by teams |
| Sidecar | Runs in the same pod as one application | One application that must be protected inside the cluster too |

## Step 1: choose a version

The chart is at `oci://ghcr.io/rakitra-apps/charts/rakitra-waf`, and uses the image `ghcr.io/rakitra-apps/rakitra-waf` of the same version. Take one from the [list of releases](../releases.md). For example:

```sh
VERSION=1.3.0
```

## Step 2, as a gateway

Write `my-values.yaml`:

```yaml
persistence:
  enabled: true
config:
  apps:
    - name: shop
      domains: [shop.example.com]
      upstreams: ["shop.default.svc.cluster.local:3000"]
```

Install it:

```sh
helm install waf oci://ghcr.io/rakitra-apps/charts/rakitra-waf --version "$VERSION" \
  --values my-values.yaml
```

The chart has a service of type `LoadBalancer` on ports 80 and 443. `kubectl get service` shows its address.

## Step 2, as an Ingress controller

```sh
helm install waf oci://ghcr.io/rakitra-apps/charts/rakitra-waf --version "$VERSION" \
  --set ingressController.enabled=true
```

An `Ingress` with the class `rakitra` becomes an application:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    rakitra.io/mode: block
spec:
  ingressClassName: rakitra
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: { name: shop, port: { number: 3000 } }
```

Without the annotation `rakitra.io/mode: block`, attacks are only recorded.

To also read `HTTPRoute` objects of the Gateway API, install its definitions in the cluster and set `ingressController.gatewayApi=true`.

## Step 2, as a sidecar

Rakitra WAF and your application share a pod, so the upstream is `127.0.0.1`:

```yaml
mode: sidecar
sidecar:
  containers:
    - name: app
      image: registry.example.com/shop:1.0
config:
  apps:
    - name: shop
      domains: [shop.example.com]
      upstreams: ["127.0.0.1:3000"]
```

## Step 3: use the CLI and the panel

With a release named `waf`, find the name of the deployment with `kubectl get deployments`, then:

```sh
kubectl exec -it deploy/waf-rakitra-waf -- /usr/bin/rakitra-waf init
kubectl exec -it deploy/waf-rakitra-waf -- /usr/bin/rakitra-waf status
kubectl port-forward deploy/waf-rakitra-waf 9180:9180
```

While `port-forward` runs, the panel is at `http://127.0.0.1:9180`.

## All values

| Value | Default | Meaning |
|---|---|---|
| `mode` | `gateway` | `gateway` or `sidecar` |
| `image.repository` | `ghcr.io/rakitra-apps/rakitra-waf` | The image |
| `image.tag` | empty | Version of the image. Empty means the version of the chart |
| `image.pullPolicy` | `IfNotPresent` | When Kubernetes downloads the image |
| `imagePullSecrets` | `[]` | Secrets for a private registry |
| `replicas` | `1` | Number of pods. Each has its own data unless you use PostgreSQL |
| `shutdownDelaySeconds` | `5` | How long a stopped pod keeps answering, so that no request is lost. `0` turns it off. Needs Kubernetes 1.30 |
| `config` | all detectors, no applications | Content of `rakitra-waf.yaml` |
| `existingSecret` | empty | Name of a Secret with files for passwords and keys. They appear in `/etc/rakitra-waf/secrets` |
| `persistence.enabled` | `false` | Keep data on a volume. When it is `false`, data is lost with the pod |
| `persistence.size` | `5Gi` | Size of the volume |
| `persistence.storageClass` | empty | Kind of storage. Empty means the default of the cluster |
| `persistence.existingClaim` | empty | Use a volume claim that already exists |
| `service.type` | `LoadBalancer` | Type of the service |
| `service.httpPort` | `80` | Port for HTTP |
| `service.httpsPort` | `443` | Port for HTTPS |
| `service.annotations` | `{}` | Annotations, for example for your cloud provider |
| `service.externalTrafficPolicy` | `Local` | `Local` keeps the address of the visitor. `Cluster` does not, but has fewer interruptions |
| `ingressController.enabled` | `false` | Make applications of `Ingress` objects |
| `ingressController.class` | `rakitra` | Class to look for |
| `ingressController.namespace` | empty | Only this namespace. Empty means all |
| `ingressController.gatewayApi` | `false` | Also read `HTTPRoute` |
| `ingressController.createIngressClass` | `true` | Create the `IngressClass` object |
| `sidecar.containers` | `[]` | Containers of your application |
| `resources` | 100m CPU and 128Mi, limit 1Gi | What the pod gets |
| `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | empty | The usual Kubernetes settings |

`helm upgrade` with changed values replaces the pods. Settings that you change in the panel do not come back into the values, so change `config` in your values file.

## Several replicas

To let replicas share events and limits, use PostgreSQL and Redis. Put both addresses in a Secret:

```sh
kubectl create secret generic waf-secrets \
  --from-literal=postgres='postgres://waf:PASSWORD@db.example.com/waf' \
  --from-literal=redis='redis://:PASSWORD@redis.example.com:6379'
```

```yaml
replicas: 2
existingSecret: waf-secrets
config:
  storage: { postgres_file: /etc/rakitra-waf/secrets/postgres }
  shared_limits: { redis_file: /etc/rakitra-waf/secrets/redis }
```

## Limits

- One backend per host, for the path `/`.
- The status of an `Ingress` is not filled in.
- From the Gateway API, only `HTTPRoute` is read.
- With MetalLB in layer 2 mode and `externalTrafficPolicy: Local`, replacing the pod on the node that has the address stops requests for about a second. `Cluster` avoids that, but the firewall then sees the address of a node instead of the visitor, so deny lists and rate limits do not work as expected.

## Update

Read [Before an update](upgrade-and-uninstall.md#before-an-update) first. Then set the new version, and give the same values as before:

```sh
VERSION=1.3.0
helm upgrade waf oci://ghcr.io/rakitra-apps/charts/rakitra-waf --version "$VERSION" \
  --values my-values.yaml
kubectl rollout status deploy/waf-rakitra-waf
kubectl exec deploy/waf-rakitra-waf -- /usr/bin/rakitra-waf status
```

If you installed it with `--set` instead of a file, repeat those options.

## Install a certain version

`--version` always decides, for `helm install` and `helm upgrade`, so a version never changes by itself. Choose one from the [list of releases](../releases.md). To go back to what ran before, with the values from then:

```sh
helm history waf
helm rollback waf
```

Before you go back, read [Go back to an old version](upgrade-and-uninstall.md#go-back-to-an-old-version).

## Remove it

```sh
helm uninstall waf
```

---

Previous: [Docker](docker.md) · Next: [From source](from-source.md)
