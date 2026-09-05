#!/bin/sh
# Render helm/app locally: no cluster, no registry, nothing published.
#
# helm/app depends on generic-app-template from an internal OCI registry that
# is not reachable outside the VPN, so `helm dependency update` cannot resolve
# it here. Instead this vendors a checkout of the template chart into
# helm/app/charts/ for the duration of the run and removes it afterwards.
#
#   dev/helm-template.sh
#   TEMPLATE_CHART_DIR=/path/to/generic-app-template dev/helm-template.sh
#
# Pass -k to keep the rendered manifests in .work/helm/ for inspection.
set -eu

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
CHART="$ROOT/helm/app"
TEMPLATE_CHART_DIR="${TEMPLATE_CHART_DIR:-$ROOT/../chart-template-library/charts/generic-app-template}"
VENDOR_DIR="$CHART/charts"
OUT_DIR="$ROOT/.work/helm"

KEEP=0
[ "${1:-}" = "-k" ] && KEEP=1

if [ ! -f "$TEMPLATE_CHART_DIR/Chart.yaml" ]; then
  echo "generic-app-template not found at: $TEMPLATE_CHART_DIR" >&2
  echo "Clone chart-template-library next to this repo, or set TEMPLATE_CHART_DIR." >&2
  exit 1
fi

cleanup() { rm -rf "$VENDOR_DIR"; }
trap cleanup EXIT INT TERM

rm -rf "$VENDOR_DIR"
mkdir -p "$VENDOR_DIR"
cp -R "$TEMPLATE_CHART_DIR" "$VENDOR_DIR/generic-app-template"
echo "==> vendored $(basename "$TEMPLATE_CHART_DIR") $(sed -n 's/^version: *//p' "$TEMPLATE_CHART_DIR/Chart.yaml")"

echo "==> helm lint"
helm lint "$CHART"

render() {
  name="$1"
  shift
  echo "==> helm template: $name"
  if [ "$KEEP" -eq 1 ]; then
    mkdir -p "$OUT_DIR"
    helm template bdp "$CHART" "$@" > "$OUT_DIR/$name.yaml"
    echo "    -> .work/helm/$name.yaml"
  else
    helm template bdp "$CHART" "$@" > /dev/null
  fi
}

render "mock"
for provider in yapily plaid teller; do
  render "$provider" --values "$CHART/values-$provider.yaml"
done
render "statefulset" --set app.workloadType=StatefulSet

echo "OK"
