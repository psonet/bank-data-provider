#!/usr/bin/env bash
# Sync the vendored fingerprint-service IDL under crates/bdp-fingerprint/proto
# from the Buf Schema Registry, at the label pinned in PINNED_LABEL.
#
#   scripts/sync-fingerprint-protos.sh          # rewrite the vendored copy
#   scripts/sync-fingerprint-protos.sh --check  # verify only (the CI drift gate)
set -euo pipefail

MODULE=buf.build/psonet/fingerprint-service-next

check=false
case "${1:-}" in
--check) check=true ;;
"") ;;
*)
  echo "usage: $0 [--check]" >&2
  exit 2
  ;;
esac

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
proto_dir="$root/crates/bdp-fingerprint/proto"
label="$(cat "$proto_dir/PINNED_LABEL")"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Only the v2 service is exported; buf resolves its transitive imports
# (money, currency, errors) and nothing else.
buf export "$MODULE:$label" \
  --path net/pso/transaction_fingerprinting/fingerprint/v2 \
  -o "$tmp"

if [[ "$check" == true ]]; then
  diff -r "$tmp/net" "$proto_dir/net"
  echo "vendored IDL matches $MODULE:$label"
else
  rm -rf "$proto_dir/net"
  cp -R "$tmp/net" "$proto_dir/net"
  echo "vendored IDL synced to $MODULE:$label"
fi
