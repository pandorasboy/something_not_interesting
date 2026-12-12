# Asset recovery handoff

Branch assets-4.03 is intentionally separate. Do not commit original asset ZIPs, staged game bytes or WebAssembly data packages containing them. Keep archives external. Next session must retain audio.zip and append subsequent archives to the cumulative stage; do not infer APK completeness.

Reproduce batch 001 with Python 3.10+ from native repository root:

    python3 asset_recovery/asset_stage.py /external/audio.zip --verify-audio-batch --inventory /external/ASSET_INVENTORY.tsv --out /external/staged-audio

For web build, use existing scripts/extract_web_assets.py in web port to construct a trusted developer base with correct full items.dat; use --base to copy/overlay verified input to a NEW staging directory. Pass -DGT_WEB_ASSETS_DIR=/external/staged-assets to the web CMake configuration. Clean build when changing asset tree. No existing source branches modified. Do not distribute build data without authorization.

Mapping evidence: pinned web root items.dat, full Legacy v5 parser from reconstructed/src/items/items_dat.cpp; browser normalize in web/audio.js; reconstructed/src/rendering/music_notes_403.cpp and world_renderer.cpp (PickNoteFromY and AdvanceSong). Raw game hash field is not SHA-256 and not verified against decoded alternate formats. Note staff-row mapping is an existing port model, not a new native proof. Missing means absent from supplied ZIP, not confirmed CDN absence. Preserve exact paths including case. Recheck missing list after each archive; verify original native callsites and resource queue/cache behavior before assigning global missing status.

Next: inspect the next supplied archive, re-run cumulative inventory, compare resource fields and exact sprite metadata, test existing decoders with real input, then browser smoke tests. No need to rebuild the port from scratch.

Run regression tests: `python3 -m unittest discover -s asset_recovery -p 'test_*.py' -v`. Optional audio verification: `python3 asset_recovery/audio_decode.py /external/staged-audio --report /external/ffmpeg.json`; `python3 asset_recovery/browser_decode.py /external/staged-audio --report /external/chromium.json` (Playwright plus Chromium required). Use Python 3.10+. The staging tool accepts multiple ZIPs, strips an optional outer assets/ wrapper for the virtual filesystem, rejects conflicting original paths and overlays only into a fresh output directory; explicit --base is copied, never modified. Use inventory output outside source and staged assets. The FFmpeg wrapper follows the command used for batch validation; wrapper itself not yet run in this session.

Full inventory table now committed; regenerate from the external original archive and compare byte-for-byte to ASSET_INVENTORY.tsv. Preserve batch-specific provenance and regenerate cumulative rows as new archives arrive.

Recreate the item mapping and missing list from the pinned web checkout:

    python3 asset_recovery/audit_item_audio.py --web-root /external/web-port --inventory ASSET_INVENTORY.tsv --mapping /external/ITEM_ASSET_MAPPING.tsv --missing /external/MISSING_ASSETS.tsv

Use cmp with committed tables; note that the Python reproducer has been fixture-tested, while the actual full input was parsed independently in the connector. Before claiming complete runtime audio coverage, audit direct code literals, dynamically constructed paths, download/cache behavior and actual playback in a full browser client.

Next input is game.zip (APK assets/game). Read `asset_recovery/AUDIO.tsv` and `asset_recovery/AUDIO_DEFERRED.md` for the closed supplied-audio scope; do not repeat completed audio validation unless new evidence changes a result. Preserve original input paths and update cumulative tables while retaining folder-specific inventories.

## Batch 002 — game.zip (partial checkpoint)

- Archive: 719 files, 37,828,036 bytes, 718 RTPACK/RTTXTR textures, all decoded with independent bounded zlib reference; one PNG-like .tmp has an invalid signature. All original ZIP CRCs pass. Three duplicate-content excess files, no case collisions. No original binaries committed.
- Full v5 items.dat parsed independently, exact EOF 1,756,076; 16116 primary references (16012 present, 104 absent), 828 game/ extra references (642 present, 186 absent). 178 unique absent game paths; absent in archive only. Raw x/y fields recorded; not a proof of every dynamic animation frame.
- GAME.tsv is a path/reference index, not the complete per-file byte metadata. Full external GAME.tsv and GAME_INVENTORY.tsv generated and pinned by hashes in ASSET_VALIDATION.json; cumulative ASSET_INVENTORY.tsv still audio-only until regenerated using both original ZIPs. Preserve existing batch 001 reports.
- Decoder source and native/web rendering models reviewed; no demonstrated decoder incompatibility for supplied RTTEX data. Existing browser decoder, upload, full visual behavior, item animation and server recovery not tested. Batch remains partial.

Re-run the existing asset_stage.py with both external ZIPs to produce cumulative ASSET_INVENTORY.tsv. Compare game-only manifest to the pinned digest first. Do not replace audio rows with game rows. Continue with actual web decoder and browser render tests.

### Reproducible archive metadata and cumulative join

    python3 asset_recovery/audit_game.py /external/game.zip --out /external/game-audit
    python3 -m unittest discover -s asset_recovery -p 'test_audit_game.py' -v
    python3 asset_recovery/merge_game_metadata.py --bytes /external/game-audit/GAME.tsv --index asset_recovery/GAME.tsv --audio ASSET_INVENTORY.tsv --out /external/game-merged

The audit and two synthetic test methods ran locally, including actual all-718 texture decode, RGB/RGBA fixtures, and malformed size/format cases. The join helper is syntax checked; the full join has not been executed. It verifies both byte-table and audio manifest digests, and rejects mismatched paths/dimensions before producing new files. Copy the two merged outputs into their corresponding branch locations after reviewing. Keep original ZIPs and staged binaries external. Do not run the merge again on already-merged inventory without adapting the pinned input check.

Pinned web-port RTTEX and inflate sources plus three headers were reconstructed locally from connector text and checked against all five Git blob SHA-1s before compiling with C++20 GCC 14.2. All 718 supplied textures decoded successfully, matching independent Python zlib RGBA SHA-256 and stored/logical dimensions exactly. No decoder modification indicated. This is native execution of the actual web decoder sources, not Emscripten, GPU upload, browser rendering or gameplay testing.

    python3 asset_recovery/verify_web_rttex.py /external/game.zip --web-root /external/web-port --report /external/game-decoder.json

### Batch 002 inventory completion (supersedes earlier transfer-limited checkpoint)

The entire original-generated game byte table was transferred and its SHA-256 matched 26bbd4cbc2e43396c8a59aa43e525d11bbd8a40283332cdff72b98c37ebcd367. The prior 549-row audio manifest also matched its pinned digest. Full cumulative ASSET_INVENTORY.tsv now contains 1,268 original files (94,251,182 bytes), SHA-256 f4be9e575159f0fabe22fdc1eadbb4a0a5b7aa19526617cc1dda2aefcde04eb9. Consolidated asset_recovery/GAME.tsv now has 897 rows (719 supplied, 178 absent references), SHA-256 5e31f83caa963f6108fdd809969ed61524b33b80c9059a40e5d8d05d9bdcd746; includes exact sizes, original hashes, CRCs, logical/stored dimensions, channels, mip count, RGBA SHA-256, and primary/extra item IDs where applicable. The previous path-only index and audio-only inventory are preserved as reproducible input snapshots. No proprietary binaries committed.

Native evidence review: avatar_pose.hpp and avatar_properties.hpp model observed pose/property fields rather than a whole renderer; font_particle.hpp and particle_emission.hpp are bounded models, not texture resource catalogs. Do not infer frame metadata from them. Actual browser/GPU and full animation parity remain open; absence of 178 referenced resources is not a blocker for supplied texture decoding.

Use these preserved inputs to reproduce the completed cumulative join (earlier command used the now-superseded path index and audio-only root manifest):

    python3 asset_recovery/audit_game.py /external/game.zip --out /external/game-audit
    python3 asset_recovery/merge_game_metadata.py --bytes /external/game-audit/GAME.tsv --index asset_recovery/GAME_PATH_REFERENCES.tsv --audio asset_recovery/AUDIO_BATCH_001_INVENTORY.tsv --out /external/game-merged

Compare generated GAME.tsv and ASSET_INVENTORY.tsv byte-for-byte against committed outputs. The merge helper's synthetic fixture passed, including rejection of dimension mismatches; full join was independently run in the connector with exact input digest verification.

## Batch 003 — interface.zip (byte validation)

- Archive SHA-256 98edf75ece71346771b091bf3118eed363abecb9086e9d6ff013882bba16d3da. 757 files / 53,842,569 bytes; all CRCs pass; 94 duplicate-content excess, no case collisions. 738 RTTEX textures pass independent reference and pinned C++ web decoder with pixel-exact SHA-256 agreement. Five RTFONT files independently parsed, 2,395 glyph records within atlas bounds, 3,775 kerning records in Ubisoft Sans. Five PSD composites decoded; layers untested. Eight text files and one JSON table inspected. Four font scripts and currencies.json contain non-UTF-8 bytes; lossless Latin-1 mapping for inspection only, original encoding not proven. Three synthetic tests passed. Browser UI and actual C++ RtFont execution not tested.
- Exact byte table SHA-256 8324ce4670f68e0c13dd3d01cc0381ab17871137596940daa0be223609911fd7 verified after transfer. Cumulative ASSET_INVENTORY.tsv now 2,025 original files / 148,093,751 bytes, SHA-256 3d1de36f5b1c6976c204ddc5d332a3957f7d2643903d6049e77f18dffdde2d21. Item and runtime reference join follows separately. Original binaries remain external.

Reproduce Batch 003 byte validation (Python 3.10+, Pillow, C++20 for native comparison):

    python3 asset_recovery/audit_interface.py /external/interface.zip --out /external/interface-audit
    python3 -m unittest discover -s asset_recovery -p 'test_audit_interface.py' -v
    python3 asset_recovery/verify_interface_rttex.py /external/interface.zip --web-root /external/web-port --report /external/interface-decoder.json

Compare INTERFACE_BYTES.tsv and INTERFACE_INVENTORY.tsv with committed copies; use asset_stage.py with all three original ZIPs to reproduce the cumulative inventory. Do not commit original assets.

### Batch 003 item reference join complete (supersedes pending mapping status)

Full pinned Legacy v5 items.dat independently parsed through exact EOF: 273 interface/ extra references, 191 present, 82 absent; 81 distinct absent item paths. Consolidated INTERFACE.tsv has 838 rows (757 supplied + 81 absent). Exact spelling/case preserved. No CDN availability claim. Original binaries remain external. Browser UI integration, actual RtFont execution and full runtime rendering remain deferred.

### Scoped interface source references

Six pinned UI source files scanned for quoted exact interface/ filenames (not an exhaustive runtime scan): 18 distinct paths, 18 present, 0 absent; 0 additional unique absent paths beyond item references. Consolidated INTERFACE.tsv now 838 rows, 81 distinct absent paths. Source locations and blob IDs in INTERFACE_RUNTIME_LITERALS.tsv. Main menu font loading uses regular/big and x2 variants; HUD game_icons uses 16x16 frames; settings store_buttons uses 256x128 frame setup. These are existing code evidence, not rendered-frame verification. No browser UI parity claim. Proceed to next archive.

## Batch 004 — shaders and supplier configuration (final supplied asset batch)

- 10 shader files / 5 matched v5 VSH/FSH pairs, 22 uniform records, 4,085 embedded source bytes; 1 separate valid UTF-8 supplier JSON. Total 11 files / 4,751 bytes, no ZIP CRC errors. Exact SHADERS.tsv and inventory SHA-256 verified on transfer. Supplier config root path assumed as assets/supplierconfig.json (separate attachment does not establish directory); correct if original APK listing proves otherwise. Original binaries remain external.
- Mesa EGL (OpenGL ES 3.2 llvmpipe): 9/10 original shaders compile, 4/5 original programs link. NormalTexture fragment fails due to missing default precision for mat4[32]. Temporary fragment precision preamble makes 10/10 compile and 5/5 link. No pixel draw, Android runtime or WebGL parity claim. Chromium 144 launched but WebGL/WebGL2 context creation failed, including alternate software flags. No browser shader compilation performed. Three synthetic parser regression tests pass.
- Web renderer pinned GLES implementation (blob 4e1636ce60baaf9e31d5e7436122e996caffb1f2) uses its own GLSL ES 3.00 premultiplied texture pipeline. Original shaders implement brightness, HSL, discard, vertex tint, Anzu width and normal lighting; original state/GL blend semantics not verified. Do not swap shaders wholesale. extract_web_assets.py only includes game/interface/audio plus items.dat, not Android shaders or supplier config. No web-port source changes.
- Full pinned 16,116-record v5 items.dat rechecked to exact EOF; no primary or extra-file field referring to shaders/ or supplierconfig.json. ITEM_ASSET_MAPPING.tsv and MISSING_ASSETS.tsv unchanged; 265 documented absent paths (6 audio, 178 game, 81 interface). No inference that all are recoverable from CDN.
- Cumulative ASSET_INVENTORY.tsv now 2,036 files / 148,098,502 bytes, SHA-256 45927e1c82338f51f08b9be999873a37bec6bca39b4bf2dfaf00111c172d493b. Prior inventory and new byte table both digest-verified. User states all asset folders have been supplied; APK completeness still not independently established. Supplied archive collection phase complete. Integration phase open (trusted items.dat base, stage all originals, run actual browser/wasm build, resolve runtime paths, exact draw/animation and font parity).

Retain all four ZIPs and standalone config externally. Use the existing staging tool for the ZIPs, plus copy the exact standalone config at its verified APK-relative location (provisionally root); validate all staged hashes against the cumulative manifest. Trusted developer base with full items.dat remains necessary for existing port extraction/build workflow. Do not use missing resource substitutions to claim parity.

### Reproduce final supplied batch

    python3 asset_recovery/audit_shaders.py /external/shaders.zip /external/supplierconfig.json --out /external/shader-audit
    python3 -m unittest discover -s asset_recovery -p 'test_audit_shaders.py' -v
    python3 asset_recovery/verify_shader_egl.py /external/shaders.zip /external/supplierconfig.json --report /external/shader-egl.json
    python3 asset_recovery/verify_shader_browser.py /external/shaders.zip /external/supplierconfig.json --report /external/shader-browser.json

Audit and three regression tests, Mesa compile/link tests, and Chromium context availability probe executed locally. The browser probe could not create a context; rerun in GPU-enabled environment. The audit output SHADERS.tsv and SHADERS_INVENTORY.tsv match committed digests; locally generated audit-only SHADERS_VALIDATION.json is augmented in the repository with integration evidence. Do not commit extracted GLSL, original config or original binaries.

## Batch 005 — remaining APK contents (outside assets/lib)

- Read-only archive SHA-256 68757ba56651d89ecf587d0fa429194b83f9651dc0d56da295dbd5f6d18fe2a8; 129 files / 12,135,830 bytes. Removed the single outer descriptive ZIP wrapper only, not any APK-internal folder. 55 binary XML documents parsed, 56 PNGs decoded, 2 DEX internal checksums and bounded identifier/class-data/code tables passed, resource table package/chunk structure valid, seven Kotlin builtins headers checked, three opaque SDK resources hashed, two text files decoded. Full table and inventory transferred with SHA-256 verification. ARSC value resolution, Kotlin/opaque SDK payload decoding and full Java decompilation not yet executed. No original binary files committed.
- Manifest identifies com.rtsoft.growtopia.osgtqol 4.03 / 294; min SDK 14, target 30, Main launcher, MultiDexApplication, OpenGL ES 2 feature. DEX 037: 8,775 class definitions and 65,525 method IDs; DEX 035: 475 and 2,939. App-specific 63 classes, 332 declared methods, 29 native declarations, 353 direct static call sites in scoped methods. This is bytecode metadata, not full semantic decompilation. Existing pinned web-port analysis/osgt_403_android_shell.md reports earlier JADX run; local JADX unavailable, network installation failed. Actual supplied DEX directly confirms native update/render, touch, resize, window, key, clipboard/keyboard and lifecycle call references (see ANDROID_SCOPED_CALLS.tsv); calls are static code order not proof of executed paths. No lib changes.
- PKCS7 detached signature over original .SF verifies with OpenSSL -noverify; .SF SHA1-Digest-Manifest matches original manifest; all 126 listed remainder entries match SHA-1, three signing metadata files not listed. Certificate trust, complete APK signing blocks v2/v3 and whole APK hash unverified. All available 1,487 earlier asset bytes (719 game, 757 interface, 10 shaders, 1 config) match signed entry digests. Original audio archive not available locally; its previous validation preserved. All 2,036 committed asset paths match the signed manifest's assets/ path set exactly; supplierconfig.json root confirmed. Signed manifest lists 2,165 paths: 2,036 assets, 126 remainder, 3 native libraries. Native lib bytes deliberately outside scope.
- APK_INVENTORY.tsv combines all 2,165 supplied non-lib files (including the three signature metadata files), 160,234,332 bytes, SHA-256 d8148b0f00b34aa2496decd2c759284f51fbc0627fc8d3923f27cacc2be25b25. ASSET_INVENTORY.tsv remains the original 2,036-row runtime asset inventory; do not feed APK root resources/DEX/signing records into web preload. Existing item mapping and 265 missing-resource rows unchanged. No browser runtime, Android device or Java execution claimed. Integration phase remains open.

Reproduce: `python3 asset_recovery/audit_apk_remainder.py /external/remaining.zip --out /external/apk-audit --asset-zip /external/game.zip --asset-zip /external/interface.zip --asset-zip /external/shaders.zip --supplier /external/supplierconfig.json` (Pillow, optional OpenSSL). Add `--asset-zip /external/audio.zip` if available to compare audio SHA1. Compare generated remainder TSVs to committed hashes. APK_INVENTORY.tsv = sorted join of `assets/`-prefixed ASSET_INVENTORY.tsv rows and APK_REMAINDER_INVENTORY.tsv rows. Keep DEX/resources/signing records outside web preload. Continue with cumulative asset staging, browser build and rendering integration.

### Batch 005 Android resource resolution (supersedes initial chunk-only checkpoint)

Dense resource table parsed: 143 type/config chunks, 3,052 configured entries, 385 unique IDs; 2,957 simple values, 95 complex entries and 189 map values structurally checked. All 111 file-backed paths resolve exactly to the 111 supplied res/ files; no unreferenced supplied res file. All five manifest resource IDs resolved (including default label Growtopia OSGT, mipmap icon in five density variants, Google Play services integer, backup/splits XML). No style/theme resolution or Android UI rendering claim. Five synthetic regression methods pass: binary XML, DEX bounds/checksum, JAR folded fields, resource table and metadata join. Full Java source decompilation remains deferred. Existing web renderer and platform adapters retained.

Reproduce ARSC and manifest resource metadata, tests and full inventory join:

    python3 asset_recovery/audit_android_resources.py /external/remaining.zip --out /external/apk-audit
    python3 -m unittest discover -s asset_recovery -p 'test_audit_apk_remainder.py' -v
    python3 asset_recovery/merge_apk_inventory.py --assets ASSET_INVENTORY.tsv --remainder asset_recovery/APK_REMAINDER_INVENTORY.tsv --out /external/APK_INVENTORY.tsv

Join verifies pinned manifests, signed asset path digest, case uniqueness, count, size and expected combined digest; actual full join was performed independently in connector; Python helper synthetic test passed. Compare output to root APK_INVENTORY.tsv. The remainder files are not browser preloads. Next: cumulative browser integration, not another APK resource collection batch.
