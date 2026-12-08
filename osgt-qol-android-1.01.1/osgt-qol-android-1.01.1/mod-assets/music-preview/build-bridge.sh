#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
test -n "$sdk" || { echo "Set ANDROID_HOME or ANDROID_SDK_ROOT"; exit 1; }
jar="$(find "$sdk/platforms" -mindepth 2 -maxdepth 2 -name android.jar | sort -V | tail -n 1)"
d8="$(find "$sdk/build-tools" -mindepth 2 -maxdepth 2 -name d8 | sort -V | tail -n 1)"
test -f "$jar" && test -x "$d8"
out="$PWD/build/music-preview"
mkdir -p "$out"
rm -rf "$out/classes" "$out/dex"
mkdir -p "$out/classes" "$out/dex"
javac -source 8 -target 8 -classpath "$jar" -d "$out/classes" mod-assets/music-preview/com/osgtqol/music/MusicImportActivity.java
mapfile -t classes < <(find "$out/classes" -name "*.class" -type f)
"$d8" --min-api 21 --lib "$jar" --output "$out/dex" "${classes[@]}"
test -s "$out/dex/classes.dex"
python3 - "$out/dex/classes.dex" "$out/music_preview_dex.hpp" <<'PY'
import pathlib, sys
b=pathlib.Path(sys.argv[1]).read_bytes()
assert b.startswith(b"dex\n")
lines=[",".join(f"0x{x:02x}" for x in b[i:i+24]) for i in range(0,len(b),24)]
pathlib.Path(sys.argv[2]).write_text("#pragma once\nstatic const unsigned char kMusicPreviewDex[] = {\n"+",\n".join(lines)+"\n};\n")
PY
echo "$out/music_preview_dex.hpp"
