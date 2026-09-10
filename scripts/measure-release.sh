#!/usr/bin/env bash
# Produce a release's verifier-registry fragment (RFC-0013 stage 3):
# one launch measurement per entry of the reference guest profile (a guest
# size × CPU model; the size names the vCPU count, which is part of the
# digest, and the memory the size is documented with, which is not), plus
# the SHA-256 of every release binary.
#
#   scripts/measure-release.sh --cli target/release/cli --version 1.4.0 \
#       --reference deploy/snp/reference-guest.json --ovmf /usr/share/ovmf/OVMF.amdsev.fd \
#       [--dist dist/nondev] --out attestation-registry-1.4.0.json
#
# Needs jq. The OVMF file is the one the reference profile names; its
# SHA-256 is recorded in every label and compared with the pin.
set -euo pipefail

cli=""; version=""; reference="deploy/snp/reference-guest.json"; ovmf=""; dist=""; out=""; allow_drift=0
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-ovmf-drift) allow_drift=1; shift ;;
    --cli) cli="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --reference) reference="$2"; shift 2 ;;
    --ovmf) ovmf="$2"; shift 2 ;;
    --dist) dist="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$cli" ] && [ -n "$version" ] && [ -n "$ovmf" ] && [ -n "$out" ] || {
  echo "usage: $0 --cli <cli binary> --version <x.y.z> --ovmf <OVMF file> --out <file> [--reference <json>] [--dist <dir>] [--allow-ovmf-drift]" >&2
  exit 2
}
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
[ -f "$ovmf" ] || { echo "OVMF file not found: $ovmf" >&2; exit 2; }

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

ovmf_sha=$(sha256_of "$ovmf")
pinned=$(jq -r '.ovmf.sha256 // empty' "$reference")
if [ -n "$pinned" ] && [ "$pinned" != "$ovmf_sha" ]; then
  echo "ERROR: OVMF $ovmf has SHA-256 $ovmf_sha; the reference profile pins $pinned." >&2
  echo "       The measurements would describe a firmware the profile does not name. Update" >&2
  echo "       deploy/snp/reference-guest.json (a reviewed change) or pass --allow-ovmf-drift." >&2
  [ "$allow_drift" = 1 ] || exit 3
fi
vmm=$(jq -r '.vmm // "qemu"' "$reference")
# Normalised to 0x<hex> so the label matches the CLI's default label form
# whatever spelling the profile uses ("1", "0x01", "0x1").
guest_features=$(printf '0x%x' "$(( $(jq -r '.guest_features // "0x1"' "$reference") ))")
kernel=$(jq -r '.kernel // empty' "$reference")
initrd=$(jq -r '.initrd // empty' "$reference")
cmdline=$(jq -r '.cmdline // empty' "$reference")
ovmf_short=${ovmf_sha:0:12}

fragments=()
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
i=0
while IFS=$'\t' read -r size vcpus cpu_type; do
  i=$((i+1))
  label="bdp v${version} · ${size} · ${vcpus} vCPU · ${cpu_type} · ${vmm} · features ${guest_features} · OVMF ${ovmf_short}"
  args=(tee measure --ovmf "$ovmf" --vcpus "$vcpus" --cpu-type "$cpu_type" --vmm "$vmm" --guest-features "$guest_features" --json --label "$label")
  [ -n "$kernel" ] && args+=(--kernel "$kernel")
  [ -n "$initrd" ] && args+=(--initrd "$initrd")
  [ -n "$cmdline" ] && args+=(--cmdline "$cmdline")
  if ! "$cli" "${args[@]}" 2>"$tmpdir/m$i.err" > "$tmpdir/m$i.json"; then
    echo "ERROR: measuring entry $i (${size}: ${vcpus} vCPU, ${cpu_type}) failed:" >&2
    cat "$tmpdir/m$i.err" >&2
    exit 4
  fi
  fragments+=("$tmpdir/m$i.json")
done < <(jq -r '.sizes as $sizes | .entries[] | [.size, $sizes[.size].vcpus, .cpu_type] | @tsv' "$reference")
[ "${#fragments[@]}" -gt 0 ] || { echo "ERROR: the reference profile has no entries" >&2; exit 4; }

binaries="[]"
if [ -n "$dist" ]; then
  [ -d "$dist" ] || { echo "ERROR: --dist $dist is not a directory" >&2; exit 2; }
  # Every release binary, dev and non-dev, named by its path under dist.
  while IFS= read -r f; do
    sha=$(sha256_of "$f")
    binaries=$(jq -c --arg name "${f#"$dist"/}" --arg sha "$sha" '. + [{name: $name, sha256: $sha}]' <<<"$binaries")
  done < <(find "$dist" -type f | sort)
  [ "$binaries" != "[]" ] || { echo "ERROR: --dist $dist holds no files" >&2; exit 2; }
fi

jq -s --argjson binaries "$binaries" '{
  schema_version: 1,
  require_production: false,
  measurements: (map(.measurements[]) | unique_by(.measurement)),
  tcb_floors: {},
  srs_digests: [],
  binaries: $binaries
}' "${fragments[@]}" > "$out"
echo "wrote $out: $(jq '.measurements | length' "$out") measurement(s), $(jq '.binaries | length' "$out") binary digest(s)" >&2
