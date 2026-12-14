#!/usr/bin/env bash
# Concurrent, individually SHA-256-verified artifact downloads.
# Usage: bash fetch_pinned_artifacts.sh DEST 'id sha256 folder' ...
# No original ELF or credentials are cached or emitted.
set -euo pipefail
dest="$1"; shift
mkdir -p "$dest"
work="$(mktemp -d "$RUNNER_TEMP/gt403-pins.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
limit="${GT403_FETCH_JOBS:-4}"
[[ "$limit" =~ ^[1-8]$ ]]
declare -A seen
pids=()
fetch_one() (
  set -euo pipefail
  local id="$1" digest="$2" name="$3"
  gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip" > "$work/$name.zip"
  printf '%s  %s\n' "$digest" "$work/$name.zip" | sha256sum -c -
  mkdir "$dest/$name"
  unzip -q "$work/$name.zip" -d "$dest/$name"
)
drain() {
  local failed=0 p
  for p in "${pids[@]}"; do wait "$p" || failed=1; done
  pids=()
  test "$failed" -eq 0
}
for record in "$@"; do
  read -r id digest name extra <<< "$record"
  [[ "$id" =~ ^[0-9]+$ && "$digest" =~ ^[0-9a-f]{64}$ && "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ && -z "$extra" ]]
  [[ ! -v "seen[$name]" && ! -e "$dest/$name" ]]
  seen[$name]=1
  fetch_one "$id" "$digest" "$name" & pids+=("$!")
  if (( ${#pids[@]} >= limit )); then drain; fi
done
drain
