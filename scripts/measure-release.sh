#!/usr/bin/env bash
# Produce a release's verifier-registry fragment (RFC-0013 stage 3):
# one launch measurement per entry of each guest profile (a guest size ×
# CPU model; the size names the vCPU count, which is part of the digest,
# and the memory the size is documented with, which is not), plus the
# SHA-256 of every release binary.
#
#   scripts/measure-release.sh --cli target/release/cli --version 3.0.0 \
#       --reference deploy/snp/reference-guest.json \
#       --reference deploy/snp/kata-guest.json \
#       [--dist dist/nondev] --out attestation-registry-3.0.0.json
#
# A profile names its firmware (`ovmf.path`) and, for measured direct
# boot, its kernel and initrd (`kernel.path`, `initrd.path`) and command
# line (`cmdline`; `{vcpus}` in it is replaced per entry). Each file with
# a `sha256` next to its path is checked before it is measured: a
# mismatch is exit 3 (unless --allow-drift), since the measurements would
# describe a file the profile does not name. Needs jq.
set -euo pipefail

cli=""; version=""; references=(); dist=""; out=""; allow_drift=0
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-drift) allow_drift=1; shift ;;
    --cli) cli="$2"; shift 2 ;;
    --version) version="$2"; shift 2 ;;
    --reference) references+=("$2"); shift 2 ;;
    --dist) dist="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$cli" ] && [ -n "$version" ] && [ -n "$out" ] && [ "${#references[@]}" -gt 0 ] || {
  echo "usage: $0 --cli <cli binary> --version <x.y.z> --reference <profile.json>... --out <file> [--dist <dir>] [--allow-drift]" >&2
  exit 2
}
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# pinned_file <profile> <field>: prints "<path> <sha256>" of the file the
# profile names under <field> (nothing if the field is absent), after
# checking the file against the pin next to it.
pinned_file() {
  local profile=$1 field=$2 path sha pinned
  path=$(jq -r ".$field.path // empty" "$profile")
  [ -n "$path" ] || return 0
  [ -f "$path" ] || { echo "ERROR: $profile: $field file not found: $path" >&2; exit 2; }
  sha=$(sha256_of "$path")
  pinned=$(jq -r ".$field.sha256 // empty" "$profile")
  if [ -n "$pinned" ] && [ "$pinned" != "$sha" ]; then
    echo "ERROR: $field $path has SHA-256 $sha; $profile pins $pinned." >&2
    echo "       The measurements would describe a file the profile does not name. Update" >&2
    echo "       the profile (a reviewed change) or pass --allow-drift." >&2
    [ "$allow_drift" = 1 ] || exit 3
  fi
  printf '%s %s\n' "$path" "$sha"
}

fragments=()
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
i=0
for reference in "${references[@]}"; do
  [ -f "$reference" ] || { echo "ERROR: profile not found: $reference" >&2; exit 2; }
  # A pin mismatch exits inside the substitution; the assignment carries it out.
  ovmf=$(pinned_file "$reference" ovmf) || exit $?
  [ -n "$ovmf" ] || { echo "ERROR: $reference names no ovmf.path" >&2; exit 2; }
  ovmf_sha=${ovmf##* }; ovmf=${ovmf%% *}
  kernel=$(pinned_file "$reference" kernel) || exit $?
  kernel=${kernel%% *}
  initrd=$(pinned_file "$reference" initrd) || exit $?
  initrd=${initrd%% *}
  cmdline_template=$(jq -r '.cmdline // empty' "$reference")
  profile=$(jq -r '.profile // empty' "$reference")
  vmm=$(jq -r '.vmm // "qemu"' "$reference")
  # Normalised to 0x<hex> so the label matches the CLI's default label form
  # whatever spelling the profile uses ("1", "0x01", "0x1").
  guest_features=$(printf '0x%x' "$(( $(jq -r '.guest_features // "0x1"' "$reference") ))")
  ovmf_short=${ovmf_sha:0:12}

  n=0
  while IFS=$'\t' read -r size vcpus cpu_type; do
    i=$((i+1)); n=$((n+1))
    label="bdp v${version} · ${profile:+$profile · }${size} · ${vcpus} vCPU · ${cpu_type} · ${vmm} · features ${guest_features} · OVMF ${ovmf_short}"
    args=(tee measure --ovmf "$ovmf" --vcpus "$vcpus" --cpu-type "$cpu_type" --vmm "$vmm" --guest-features "$guest_features" --json --label "$label")
    [ -n "$kernel" ] && args+=(--kernel "$kernel")
    [ -n "$initrd" ] && args+=(--initrd "$initrd")
    [ -n "$cmdline_template" ] && args+=(--cmdline "${cmdline_template//\{vcpus\}/$vcpus}")
    if ! "$cli" "${args[@]}" 2>"$tmpdir/m$i.err" > "$tmpdir/m$i.json"; then
      echo "ERROR: measuring $reference entry $n (${size}: ${vcpus} vCPU, ${cpu_type}) failed:" >&2
      cat "$tmpdir/m$i.err" >&2
      exit 4
    fi
    fragments+=("$tmpdir/m$i.json")
  done < <(jq -r '.sizes as $sizes | .entries[] | [.size, $sizes[.size].vcpus, .cpu_type] | @tsv' "$reference")
  [ "$n" -gt 0 ] || { echo "ERROR: $reference has no entries" >&2; exit 4; }
done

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
