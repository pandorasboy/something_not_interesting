# Growtopia 4.03 ARM64 QoL test build

This repository contains the modified native source and build inputs. Unchanged upstream code and vendor dependencies are obtained from the pinned public gtModLoader/osgt-qol-android commit 02f414a8950e4d266c3324287b0aa489001d18aa during CI. Original APKs, song files, and previous binaries are not included.

## Installation

1. Open the latest successful [Android ARM64 QOL test build](../../actions/workflows/android-arm64-test.yml).
2. Download the libosgtqol-403-music-preview artifact and extract libosgtqol.so.
3. Select the original Growtopia 4.03 ARM64 APK and libosgtqol.so in [GrowSlopPatcher](https://github.com/cernodile/GrowSlopPatcher), patch, then install the resulting APK.

There is only one deliverable, libosgtqol.so. The Android document-picker helper is compiled to DEX at build time and embedded in the ELF; it is loaded by the native library at runtime. No extra APK files, manifest changes, additional native libraries or custom patcher are required.

## Music Preview

Import a .GMSF from the start menu Options, then enter a world and type /music. Playback and sheet preview are independent and local-only. The import is saved in private app storage. The in-game world is not changed.

Tap BPM on the right-side picker to open a stock native text-entry dialog, then enter 20–200 and Apply BPM. Reset BPM restores the imported tempo. The only preview commands are the 4.03-native /items, /effects, /weather, and /music. Newer-client catalogs, bundled texture tooling and carrier previews are not included.

Regular world music: a guarded native FindMusic cache reuses sheet-discovery results on stable tilemaps, invalidates on map/revision changes and periodically revalidates. It does not replace native audio scheduling. Preview note columns are pre-indexed. Native symbol availability, actual timing improvements, picker lifecycle, rendering and packet isolation still require testing on an original 4.03 ARM64 client.

## Local build

Clone this repository. Clone the pinned public upstream repository, copy its missing src files and vendor directory into the nested project directory without replacing modified files. Set ANDROID_NDK to NDK r17c and ANDROID_HOME to an SDK with Android build-tools and platform installed. From the nested project directory:

```sh
bash mod-assets/music-preview/build-bridge.sh
cmake --preset "android-arm64 Release" -DCMAKE_CXX_COMPILER_WORKS=ON -DCMAKE_C_COMPILER_WORKS=ON
cmake --build --preset build-release --parallel 2
```

Output: build/arm64-rel/src/libosgtqol.so. See the upstream MIT license in the nested project.

### Buffered stock sheet audio (experimental)
Under OSGT-QOL Settings / Performance, enable Buffered music playback and leave original music timing disabled. The engine's exact ARM64 AdvanceSong call is routed into a predecoded stereo PCM mixer only after all discovered samples load. Original note selection, repeat behavior, lock permissions, gain and game audio stay native. A fixed 180 ms scheduling lead absorbs normal frame jitter; AudioTrack renders each queued note at its sample-frame deadline. A verified RELRO data slot is redirected only after entering a world and preparing all samples, not at startup. Unsupported assets or engine revisions fall back to native playback. No song recordings, audio assets or additional shared libraries are distributed. Device testing is required; logcat tag OSGTMusic reports readiness, fallback and late/underrun counts.
