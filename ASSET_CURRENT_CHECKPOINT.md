# Asset current checkpoint

Batch 001: audio.zip, original external input, branch assets-4.03. Native base dd2d6b124cd593407d21222f6b5a6780907e369b; web snapshot 6692a8ed6bda9864f9d63d3a6d07743b5d6e94be. Both recursive trees inspected (782 native and 3482 web entries); source inspection scoped to asset/audio integration, not every source file.

- 549 files, 56,423,146 uncompressed bytes, all CRC and FFmpeg full decode passed. 496 WAV (PCM), 53 Ogg Vorbis. No path/case collisions. Three mixed-case filenames preserved.
- Root items.dat decoded as full Legacy v5, 16116 dense IDs, exact EOF 1756076. 339 extra_file audio references; 332 resolve after case-sensitive global mp3-to-ogg replacement; 7 absent in supplied audio. 30 note item IDs, 420 staff rows; 0 absent note rows. 6 unique missing paths. No CDN status inferred.
- ASSET_INVENTORY.tsv now contains the full exact per-file path, size, SHA-256 and CRC32 inventory, digest 8e8bdd22066d06dc0241f5f0744babfb7ea20d24ae51c72abf1f2b784db6cb2a. The complete original-generated table is committed and verified; no original audio bytes committed. Earlier validation-status index preserved at asset_recovery/AUDIO_BATCH_001_PATH_STATUS.tsv.
- Existing web/audio.js loads cache first then /assets; CMake preloads GT_WEB_ASSETS_DIR. Existing backend uses WebAudio decode, not an RTTEX-style audio wrapper. No new decoder indicated by observed PCM/Vorbis data. Chromium 144.0.7559.96 decoded all 549 files via OfflineAudioContext; actual game playback, cache collisions, other browsers and live world behaviour unverified.
- Native audio.cpp models gain and Android bridge semantics; music.cpp models music scan/tempo, not decoding. Web music_notes_403.cpp and world_renderer.cpp define note path selection. Preserve existing web logic rather than reimplement it.
- Texture, pet, animation, particle, weather and fonts: not validated from this audio-only input. Full item-to-texture mapping deferred to relevant resource batches. Existing rttex.cpp/rtfont.cpp and avatar/weather/particle models are candidate evidence, not verified coverage.

Implementation batch: asset_recovery/asset_stage.py verified all staged files against SHA-256; regenerated manifest matched pinned hash exactly. Two synthetic regression tests passed. Browser smoke test decoded all files; no proprietary files or derived audio samples were committed. Native/web branches remain unchanged. Full Emscripten build not executed (emcc and trusted developer asset base unavailable).

Added asset_recovery/audit_item_audio.py, a pinned full-v5 mapping reproducer with dense ID, record bounds and exact EOF checks. Its synthetic fixture passed (including truncated, trailing and non-dense rejection); the original database comparison was independently executed against the actual root binary via the connector. Run the Python reproducer against the pinned web checkout and compare TSVs. Exhaustive static runtime-literal scanning across all web sources was not completed; this batch's missing list covers direct item fields and staff-row paths only.

Follow-up: folder-specific `asset_recovery/AUDIO.tsv` consolidates 549 verified files and six absent references. `asset_recovery/AUDIO_DEFERRED.md` records the CDN hash gate and deferred availability questions. Audio does not block the next client-side game.zip batch; login recovery is not guaranteed for zero-hash entries.

## Batch 002 — game.zip (partial checkpoint)

- Archive: 719 files, 37,828,036 bytes, 718 RTPACK/RTTXTR textures, all decoded with independent bounded zlib reference; one PNG-like .tmp has an invalid signature. All original ZIP CRCs pass. Three duplicate-content excess files, no case collisions. No original binaries committed.
- Full v5 items.dat parsed independently, exact EOF 1,756,076; 16116 primary references (16012 present, 104 absent), 828 game/ extra references (642 present, 186 absent). 178 unique absent game paths; absent in archive only. Raw x/y fields recorded; not a proof of every dynamic animation frame.
- GAME.tsv is a path/reference index, not the complete per-file byte metadata. Full external GAME.tsv and GAME_INVENTORY.tsv generated and pinned by hashes in ASSET_VALIDATION.json; cumulative ASSET_INVENTORY.tsv still audio-only until regenerated using both original ZIPs. Preserve existing batch 001 reports.
- Decoder source and native/web rendering models reviewed; no demonstrated decoder incompatibility for supplied RTTEX data. Existing browser decoder, upload, full visual behavior, item animation and server recovery not tested. Batch remains partial.

Reference auditor and two fixture tests executed locally; reproducible scripts committed. Metadata merge helper syntax checked only; see handoff for exact commands and pinned digest checks.

Pinned web-port RTTEX and inflate sources plus three headers were reconstructed locally from connector text and checked against all five Git blob SHA-1s before compiling with C++20 GCC 14.2. All 718 supplied textures decoded successfully, matching independent Python zlib RGBA SHA-256 and stored/logical dimensions exactly. No decoder modification indicated. This is native execution of the actual web decoder sources, not Emscripten, GPU upload, browser rendering or gameplay testing.

### Batch 002 inventory completion (supersedes earlier transfer-limited checkpoint)

The entire original-generated game byte table was transferred and its SHA-256 matched 26bbd4cbc2e43396c8a59aa43e525d11bbd8a40283332cdff72b98c37ebcd367. The prior 549-row audio manifest also matched its pinned digest. Full cumulative ASSET_INVENTORY.tsv now contains 1,268 original files (94,251,182 bytes), SHA-256 f4be9e575159f0fabe22fdc1eadbb4a0a5b7aa19526617cc1dda2aefcde04eb9. Consolidated asset_recovery/GAME.tsv now has 897 rows (719 supplied, 178 absent references), SHA-256 5e31f83caa963f6108fdd809969ed61524b33b80c9059a40e5d8d05d9bdcd746; includes exact sizes, original hashes, CRCs, logical/stored dimensions, channels, mip count, RGBA SHA-256, and primary/extra item IDs where applicable. The previous path-only index and audio-only inventory are preserved as reproducible input snapshots. No proprietary binaries committed.

Native evidence review: avatar_pose.hpp and avatar_properties.hpp model observed pose/property fields rather than a whole renderer; font_particle.hpp and particle_emission.hpp are bounded models, not texture resource catalogs. Do not infer frame metadata from them. Actual browser/GPU and full animation parity remain open; absence of 178 referenced resources is not a blocker for supplied texture decoding.

## Batch 003 — interface.zip (byte validation)

- Archive SHA-256 98edf75ece71346771b091bf3118eed363abecb9086e9d6ff013882bba16d3da. 757 files / 53,842,569 bytes; all CRCs pass; 94 duplicate-content excess, no case collisions. 738 RTTEX textures pass independent reference and pinned C++ web decoder with pixel-exact SHA-256 agreement. Five RTFONT files independently parsed, 2,395 glyph records within atlas bounds, 3,775 kerning records in Ubisoft Sans. Five PSD composites decoded; layers untested. Eight text files and one JSON table inspected. Four font scripts and currencies.json contain non-UTF-8 bytes; lossless Latin-1 mapping for inspection only, original encoding not proven. Three synthetic tests passed. Browser UI and actual C++ RtFont execution not tested.
- Exact byte table SHA-256 8324ce4670f68e0c13dd3d01cc0381ab17871137596940daa0be223609911fd7 verified after transfer. Cumulative ASSET_INVENTORY.tsv now 2,025 original files / 148,093,751 bytes, SHA-256 3d1de36f5b1c6976c204ddc5d332a3957f7d2643903d6049e77f18dffdde2d21. Item and runtime reference join follows separately. Original binaries remain external.

### Batch 003 item reference join complete (supersedes pending mapping status)

Full pinned Legacy v5 items.dat independently parsed through exact EOF: 273 interface/ extra references, 191 present, 82 absent; 81 distinct absent item paths. Consolidated INTERFACE.tsv has 838 rows (757 supplied + 81 absent). Exact spelling/case preserved. No CDN availability claim. Original binaries remain external. Browser UI integration, actual RtFont execution and full runtime rendering remain deferred.

### Scoped interface source references

Six pinned UI source files scanned for quoted exact interface/ filenames (not an exhaustive runtime scan): 18 distinct paths, 18 present, 0 absent; 0 additional unique absent paths beyond item references. Consolidated INTERFACE.tsv now 838 rows, 81 distinct absent paths. Source locations and blob IDs in INTERFACE_RUNTIME_LITERALS.tsv. Main menu font loading uses regular/big and x2 variants; HUD game_icons uses 16x16 frames; settings store_buttons uses 256x128 frame setup. These are existing code evidence, not rendered-frame verification. No browser UI parity claim. Proceed to next archive.
