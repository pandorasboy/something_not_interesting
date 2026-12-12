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
