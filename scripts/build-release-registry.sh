#!/usr/bin/env bash
# Mirror every release's signed attestation-registry-<version>.json that verifies
# under an accepted key, byte for byte, and index them in releases.json.
set -euo pipefail

cli=""; repo=""; signers=(); site=""; expect=""
while [ $# -gt 0 ]; do
  case "$1" in
    --cli) cli="$2"; shift 2 ;;
    --repo) repo="$2"; shift 2 ;;
    --signer) signers+=("$2"); shift 2 ;;
    --site) site="$2"; shift 2 ;;
    --expect-version) expect="${2#v}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$cli" ] && [ -n "$repo" ] && [ "${#signers[@]}" -gt 0 ] && [ -n "$site" ] || {
  echo "usage: $0 --cli <cli binary> --repo <owner/name> --signer <hex>... --site <empty dir> [--expect-version <x.y.z>]" >&2
  echo "needs gh (authenticated) and jq; --expect-version defaults to the newest release with a verified fragment" >&2
  exit 2
}
signer_args=()
for s in "${signers[@]}"; do
  [[ "$s" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "ERROR: --signer $s is not a 32-byte hex public key" >&2; exit 2; }
  signer_args+=(--signer "$s")
done
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v gh >/dev/null || { echo "gh is required" >&2; exit 2; }
[ -x "$cli" ] || { echo "ERROR: --cli $cli is not an executable" >&2; exit 2; }
[ -z "$(ls -A "$site" 2>/dev/null)" ] || { echo "ERROR: --site $site is not empty" >&2; exit 2; }

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$site/fragments"

# Drafts are invisible to the public and have no assets worth mirroring.
# The listing can trail a release created moments ago, so when a version
# is expected the listing is fetched again until it shows up.
list_releases() {
  gh api --paginate "repos/$repo/releases" \
    | jq -s 'add | map(select(.draft == false) | {tag: .tag_name, published_at, prerelease, assets: [.assets[].name]})' \
    > "$tmpdir/releases.json"
}
for attempt in 1 2 3 4 5; do
  list_releases
  [ -n "$expect" ] || break
  jq -e --arg tag "v$expect" '.[] | select(.tag == $tag)' "$tmpdir/releases.json" >/dev/null && break
  if [ "$attempt" = 5 ]; then
    echo "ERROR: release v$expect is not in $repo's release listing after $attempt attempts" >&2
    exit 4
  fi
  echo "release v$expect not listed yet (attempt $attempt); retrying in 15 s" >&2
  sleep 15
done
[ "$(jq length "$tmpdir/releases.json")" -gt 0 ] || { echo "ERROR: $repo has no published releases" >&2; exit 2; }

entries=()
without=()
unverifiable=()
i=0
while IFS=$'\t' read -r tag published_at gh_prerelease; do
  version="${tag#v}"
  asset="attestation-registry-${version}.json"
  if ! jq -e --arg tag "$tag" --arg a "$asset" '.[] | select(.tag == $tag) | .assets | index($a)' "$tmpdir/releases.json" >/dev/null; then
    # A fragment under another name is a pipeline bug, not a release to skip.
    if jq -e --arg tag "$tag" '.[] | select(.tag == $tag) | .assets[] | select(startswith("attestation-registry-"))' "$tmpdir/releases.json" >/dev/null; then
      echo "ERROR: $tag carries a fragment that is not named $asset" >&2
      exit 2
    fi
    without+=("$tag")
    continue
  fi
  i=$((i+1))
  gh release download "$tag" --repo "$repo" --pattern "$asset" --dir "$tmpdir/$tag"
  fragment="$tmpdir/$tag/$asset"
  # The CLI exits 2 for anything it cannot parse, a short download included;
  # only a JSON document with a schema_version may be listed as another schema.
  jq -e '.schema_version | numbers' "$fragment" >/dev/null 2>&1 || {
    echo "ERROR: $tag: $asset is not a registry document (corrupt download or tampered asset); refusing to publish the registry" >&2
    exit 3
  }
  set +e
  "$cli" release verify --registry "$fragment" "${signer_args[@]}" 2>"$tmpdir/verify.err"
  status=$?
  set -e
  cat "$tmpdir/verify.err" >&2
  reason=$(tail -n1 "$tmpdir/verify.err")
  reason=${reason#"$fragment: "}
  case "$status" in
    0) ;;
    # Another schema (2) or a signature by a key no longer accepted (3) is
    # listed, not mirrored; a bad signature or field (1) fails the run.
    # Exit 2 is trusted only when the reason says the document is of
    # another schema: an older CLI exits 2 for a bad signature too, and a
    # tampered fragment must never be listed as merely unreadable.
    2) if [[ "$reason" =~ unknown\ field|schema ]]; then
         unverifiable+=("$(jq -cn --arg version "$version" --arg tag "$tag" --arg reason "$reason" \
            '{version: $version, tag: $tag, reason: $reason}')")
         continue
       fi
       echo "ERROR: $tag: $asset failed verification (cli exit 2: $reason); refusing to publish the registry" >&2
       exit 3 ;;
    3) unverifiable+=("$(jq -cn --arg version "$version" --arg tag "$tag" --arg reason "$reason" \
          '{version: $version, tag: $tag, reason: $reason}')")
       continue ;;
    *) echo "ERROR: $tag: $asset failed verification (cli exit $status: $reason); refusing to publish the registry" >&2
       exit 3 ;;
  esac
  cp "$fragment" "$site/fragments/$asset"
  # A tag with a pre-release identifier is a pre-release whatever GitHub's flag says.
  jq -c --arg version "$version" --arg tag "$tag" --arg published_at "$published_at" \
        --argjson gh_prerelease "$gh_prerelease" \
        --arg fragment "fragments/$asset" --arg sha "$(sha256_of "$fragment")" '{
    version: $version,
    tag: $tag,
    prerelease: ($gh_prerelease or ($version | contains("-"))),
    published_at: $published_at,
    fragment: $fragment,
    fragment_sha256: $sha,
    signers: [.signatures[].signer],
    measurements: .measurements,
    binaries: .binaries
  }' "$fragment" > "$tmpdir/e$i.json"
  entries+=("$tmpdir/e$i.json")
done < <(jq -r '.[] | [.tag, .published_at, .prerelease] | @tsv' "$tmpdir/releases.json")
[ "${#entries[@]}" -gt 0 ] || { echo "ERROR: no release of $repo carries a fragment" >&2; exit 2; }

# Semver precedence as a jq sort key: build metadata is ignored, a tag that is
# not semver sorts below every one that is, numbers before strings.
semver_key='def semver_key: ltrimstr("v") | if test("^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$") then [1] + (split("+")[0] | split("-") | (.[0] | split(".") | map(tonumber)) + (if length > 1 then [0, (.[1:] | join("-") | split(".") | map(if test("^[0-9]+$") then tonumber else . end))] else [1] end)) else [0, .] end;'
without_json=$(printf '%s\n' "${without[@]+"${without[@]}"}" | jq -R 'select(length > 0)' | jq -s "$semver_key"'sort_by(semver_key) | reverse')
unverifiable_json=$(printf '%s\n' "${unverifiable[@]+"${unverifiable[@]}"}" | jq -s "$semver_key"'sort_by(.version | semver_key) | reverse')

if [ -z "$expect" ]; then
  expect=$(jq -rs "$semver_key"'map(.version) | sort_by(semver_key) | last' "${entries[@]}")
fi
if ! jq -e --arg v "$expect" 'select(.version == $v)' "${entries[@]}" >/dev/null; then
  echo "ERROR: release $expect has no verifiable fragment in the listing (not published yet, or unreadable by this CLI)" >&2
  exit 4
fi

jq -s --arg repo "$repo" --argjson without "$without_json" --argjson unverifiable "$unverifiable_json" "$semver_key"'
  (sort_by(.version | semver_key) | reverse) as $releases
  | {
    format: "bdp-release-registry-index",
    format_version: 1,
    source_repository: $repo,
    fragment_schema_version: 1,
    latest: $releases[0].version,
    latest_stable: (first($releases[] | select(.prerelease | not) | .version) // null),
    releases: $releases,
    measurements: (reduce ($releases | reverse | .[]) as $r ({};
      reduce $r.measurements[] as $m (.;
        .[$m.measurement | ascii_downcase] |= {platform: $m.platform, versions: ((.versions // []) + [$r.version])}))),
    unverifiable_fragments: $unverifiable,
    releases_without_fragment: $without
  }' "${entries[@]}" > "$site/releases.json"

cat > "$site/index.html" <<EOF
<!doctype html>
<meta charset="utf-8">
<title>bank-data-provider release registry</title>
<h1>bank-data-provider release registry</h1>
<p><a href="releases.json">releases.json</a> lists every release of
<code>$repo</code> that published a signed attestation-registry fragment, with the
fragment's SEV-SNP launch measurements and release binary digests copied from it.
Each entry's <code>fragment</code> is the path of the signed file itself, byte for
byte as attached to the release.</p>
<p><code>latest</code> is the newest release, pre-releases included;
<code>latest_stable</code> is the newest release without a pre-release tag, or
<code>null</code> when there is none yet. A production consumer follows
<code>latest_stable</code>.</p>
<p>The index is a directory, not a trust root. Anything security-relevant is in the
fragment and covered by the release signature; verify a fragment with
<code>cli release verify --registry &lt;fragment&gt; --signer &lt;release public key&gt;</code>
and pin the key from a channel you trust.</p>
EOF

echo "wrote $site/releases.json: $(jq '.releases | length' "$site/releases.json") verified fragment(s), $(jq '.measurements | length' "$site/releases.json") distinct measurement(s), $(jq '.unverifiable_fragments | length' "$site/releases.json") unreadable fragment(s), $(jq '.releases_without_fragment | length' "$site/releases.json") release(s) without one" >&2
