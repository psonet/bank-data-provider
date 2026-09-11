#!/usr/bin/env bash
# Export the IDL of the upstream gRPC contracts this workspace generates Rust
# bindings from.
#
# volo-build compiles `.proto` files from disk, so a contract published to the
# Buf Schema Registry is exported here, with its transitive dependencies, by
# `buf export`. The pin is the BSR commit — immutable, where a label such as
# `v0.2.0` can be re-pointed — and the exported tree is committed so that a
# build needs neither `buf` nor the network. CI runs `--check` to prove the
# committed tree is byte-identical to the pinned export, the way `buf.lock`
# would if a local module imported these files (none does, so `buf.yaml deps`
# cannot carry the pin: buf refuses a dependency nothing imports).
#
#   scripts/sync-idl.sh          re-export every module into its directory
#   scripts/sync-idl.sh --check  exit 1 if a committed tree differs
#
# Taking a new contract release:
#
#   buf registry module label info buf.build/psonet/pso-currency-exchange-rate:v0.3.0
#
# prints the label's commit; put it in the table below with the label beside
# it, run this script, `cargo check -p <crate>`, commit the result.
set -euo pipefail

cd "$(dirname "$0")/.."

# module:commit                                                              destination                     label
MODULES=(
  "buf.build/psonet/pso-currency-exchange-rate:a17a9693cec44db491655eb8f92c9440 crates/bdp-exchange-rate/proto v0.2.1"
)

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

command -v buf >/dev/null || { echo "buf is not installed: https://buf.build/docs/cli/installation" >&2; exit 1; }

status=0
for entry in "${MODULES[@]}"; do
  read -r module dest label <<<"$entry"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  buf export "$module" -o "$tmp"
  if [ "$check" -eq 1 ]; then
    if diff -r "$tmp" "$dest" >/dev/null; then
      echo "ok       $dest matches $module ($label)"
    else
      echo "DRIFT    $dest differs from $module ($label); run scripts/sync-idl.sh" >&2
      diff -r "$tmp" "$dest" >&2 || true
      status=1
    fi
  else
    rm -rf "$dest"
    mkdir -p "$(dirname "$dest")"
    mv "$tmp" "$dest"
    echo "exported $module ($label) -> $dest"
  fi
  rm -rf "$tmp"
done
exit "$status"
