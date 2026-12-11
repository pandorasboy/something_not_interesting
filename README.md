# Growtopia 4.03 ARM64 QoL test build

This repository contains the modified native source and build inputs. Unchanged upstream code and vendor dependencies are obtained from the pinned public gtModLoader/osgt-qol-android commit 02f414a8950e4d266c3324287b0aa489001d18aa during CI. Original APKs, song files, and previous binaries are not included.

## Installation

1. Download the [4.03 tile-layout build](../../raw/android-4.03-tiles-stock-music/libosgtqol.so) or build it locally.
2. Select the original Growtopia 4.03 ARM64 APK and libosgtqol.so in [GrowSlopPatcher](https://github.com/cernodile/GrowSlopPatcher), patch, then install the resulting APK.

There is only one deliverable, libosgtqol.so. The Android document-picker helper is compiled to DEX at build time and embedded in the ELF; it is loaded by the native library at runtime. No extra APK files, manifest changes, additional native libraries or custom patcher are required.

## Tile Layouts

In a world, type `/tiles` to open the right-side layout panel. **Export .GTILES**
saves the current world to Downloads and adds a copy to the local list. On
Android versions below 10 the file goes in the game's external Downloads folder. **Import**
opens the Android picker for a `.gtiles` file. Select a layout to preview it from
the top-left of the current world. **Hide preview** clears the overlay.
Each row has a **Delete** button. The confirmation shows the whole filename
and removes its saved copy from the local list.

The file records every tile coordinate, foreground and background items, tile
flags, visual selectors, and extra type tags. Hidden music sheets are retained in the saved layers. A 4.03 export also records the
texture and frame grid used to resolve each item’s saved selector. It preserves the item on 4.03 Display
Blocks, the four item slots on Display Shelves, and locally rendered stacks and
quantities inside Display Boxes and Transmatter Fields. Other tile-specific
configuration is represented by its extra type only.

Matching layers stay in the stock renderer. Re-export 5.62 layouts with the
updated exporter to include source artwork and item identities. The preview
prefers matching 4.03 artwork for world tiles. Shelf previews use available
exported icons or 4.03's icon atlas. Re-export a v3 preset to replace the
older embedded crops.
A blue top-left square marks an extra block at an empty position. A red square
marks a wrong block and appears alongside the translucent correct block when
its artwork is available. Wallpaper previews draw during the background pass
so live foreground tiles stay in front. Display Blocks use stock item sizing, and each shelf
slot keeps its own preview. Some animated or configured
appearances differ from placed tiles. Export and preview use the local map.

For generated designs and image palettes, see [the format and JSON generator](docs/gtiles.md).

## Music Preview

Import a .GMSF or ZIP from the start menu Options, then enter a world and type /music. Playback and sheet preview are independent and local-only. The picker reports each import result. ZIPs support nested folders, up to 128 entries and a 24 MiB archive. Unsafe paths and corrupt entries are rejected. Conflicting filenames receive a numbered suffix. In `/music`, select a song and confirm **Delete selected song** to remove it from private app storage.

In a world with placed music sheets or an exportable Audio Rack, **Export .GMSF**
appears in the same `/music` panel. It saves ordinary sheets, repeat markers,
and locally loaded Audio Rack notes and volume to **Downloads** on Android 10
and later, or the game's external Downloads folder on earlier versions.
The export preserves staff positions and uses the current world tempo when
available. GMSF holds one item per cell, so an existing note sheet or repeat
marker takes priority over an overlapping rack. A rack can occupy a cell with
a blank sheet. The export reports racks with missing, unsupported, or
overlapping settings. It reads the local world map, excludes virtual preview
tiles, and sends no packets.

With **Show sheets** enabled, wrench a preview-only Audio Rack to inspect and edit its five local note slots and volume. The Repeat Start and Repeat End forms show the imported staff row. Preview blocks use the corresponding 4.03 atlas at 136/255 alpha. Real foreground blocks and placed repeat gears retain priority.

Tap BPM on the right-side picker to open a stock native text-entry dialog, then enter 20–200 and Apply BPM. Reset BPM restores the imported tempo. The 4.03 preview commands are /items, /effects, /weather, /music, and /tiles. Newer-client catalogs, bundled texture tooling and carrier previews are not included.

## In-world music performance

Enable **OSGT-QOL Settings → Performance → Optimize in-world music** to
reuse resolved sheet sample filenames for the active world. Stock 4.03
looks up the sample path again for every audible note, including a file
existence check. The first use of a sample still goes through that lookup.
The cache clears on map load, world exit, or disabling the option. Stock
sequencing and audio submission still handle tempo, repeats, volume, and stop.

**Log music timing** controls diagnostics independently. Capture
`adb logcat -s OSGTMusicTiming:I` to see frame cadence, stock column dispatch
duration, stock filename lookup cost, and local `/music` preview dispatch.
Test each playback mode at the same FPS limit and volume with a dense passage,
a repeat, and a tempo change. Compare cold and warm runs. The stock timing
log estimates capped song-clock overshoot. Android sample decoding and
audio output latency require a separate device measurement.

## Local build

Clone this repository. Clone the pinned public upstream repository, copy its missing src files and vendor directory into the nested project directory without replacing modified files. Set ANDROID_NDK to NDK r17c and ANDROID_HOME to an SDK with Android build-tools and platform installed. From the nested project directory:

```sh
bash mod-assets/music-preview/build-bridge.sh
cmake --preset "android-arm64 Release" -DCMAKE_CXX_COMPILER_WORKS=ON -DCMAKE_C_COMPILER_WORKS=ON
cmake --build --preset build-release --parallel 2
```

Output: build/arm64-rel/src/libosgtqol.so. See the upstream MIT license in the nested project.
