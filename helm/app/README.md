# `bdp` Helm chart

Deploys one Bank Data Provider server. The binary is the same for every
provider — which one it runs as is decided by the image tag and the config
file, so the chart is installed once per provider you need:

```sh
helm install bdp-mock   helm/app                                    # defaults
helm install bdp-yapily helm/app -f helm/app/values-yapily.yaml
helm install bdp-plaid  helm/app -f helm/app/values-plaid.yaml
helm install bdp-teller helm/app -f helm/app/values-teller.yaml
```

Everything shared — ports, probes, resources, entrypoint — lives once in
`values.yaml`. A `values-<provider>.yaml` carries only the tag and the config.

| | value |
|---|---|
| Image | `ghcr.io/psonet/bank-data-provider:<version>-<binary>` |
| gRPC | 8080 (`grpc.health.v1.Health` backs the readiness probe) |
| Provider HTTP | 8081 — consent page (mock), OAuth callback (Yapily/Plaid), hosted Connect and webhooks (Teller) |
| Management | 9090 — `/metrics` and `/health`, cluster-internal |

## Rendering it locally

The `generic-app-template` dependency lives in an internal OCI registry that is
unreachable outside the VPN, so `helm dependency update` will not resolve it
from a laptop. Use the script instead — it vendors a checkout of the template
chart for the duration of the run and cleans up after itself:

```sh
dev/helm-template.sh          # lint + render every provider
dev/helm-template.sh -k       # also keep the manifests under .work/helm/
TEMPLATE_CHART_DIR=/path/to/generic-app-template dev/helm-template.sh
```

It expects `chart-template-library` checked out next to this repo.

`helm template` renders but does not schema-check, and some mistakes only
surface at apply time — a probe carrying two handler types, for instance. If
you have `kubeconform`, run it over the kept manifests:

```sh
kubeconform -ignore-missing-schemas -strict .work/helm/*.yaml
```

`-ignore-missing-schemas` is needed for `ServiceMonitor`, which is a CRD.

## Configuration

Each binary reads exactly one HOCON file, passed as `-c`, layered over the
defaults compiled into it. The chart renders that file into a Secret
(`secretConfigFiles`) and replaces the image's entrypoint so it is the only
config the binary is told about:

```
command: [/usr/local/bin/server]
args:    [-vv, -c, /etc/server/app.conf]
```

Values ship with `REPLACE_ME` placeholders. Supply the real ones at deploy time
from whatever holds your secrets, rather than committing them:

```sh
helm upgrade --install bdp-mock helm/app -f secrets.yaml
```

where `secrets.yaml` overrides `app.secretConfigFiles.app.conf.content` in full.
Every provider needs, at minimum:

- a Postgres DSN — the chart deploys no database, point it at an existing one;
- a random 32-byte hex `tee.sealing_key` (the embedded default is all zeros);
- a `fingerprint` block with `endpoint` and `attester`. These are required as of
  v3.0.0-rc.6 and have no defaults on purpose: a placeholder endpoint would
  start cleanly and fingerprint nothing. The binary refuses to start without
  them, naming the missing key.

## Clusters without a prometheus-operator

`serviceMonitor` is on by default and renders a `ServiceMonitor`, whose CRD only
exists where prometheus-operator is installed. Installing into a cluster without
it fails on the unknown kind:

```sh
helm install bdp-mock helm/app --set app.serviceMonitor.enabled=false
```

## Ingress, network policy, Istio

All off by default. The underlying template supports `ingress`, `networkPolicy`
and `istio`; see `generic-app-template`'s own `values.yaml` for the shape. The
provider HTTP port is the one that needs external exposure — the gRPC and
management ports are cluster-internal.

## Version

Releases derive every version from the git tag: `.github/workflows/chart.yml`
stamps the chart version and the image tags before packaging, so nothing here
has to be bumped by hand.
