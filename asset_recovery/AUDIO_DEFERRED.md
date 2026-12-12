# Audio batch 001 — client-side closure and deferred resources

Original input: audio.zip (SHA-256 4f5b51bf4c5365bb013a903d9d44b2b146854f61d0878c7e5714bb46538b7c4a). The 549 supplied files are verified and preserved externally. `asset_recovery/AUDIO.tsv` is the consolidated folder-specific table (549 present + 6 absent paths), with original byte counts, SHA-256, CRC32, direct item IDs, note item IDs and expected game hash fields. No audio files or placeholders are added to Git.

## Missing resources: deferred, not a blocker for game.zip

| Path | Item IDs | Root items.dat hash | Existing login CDN scanner |
| --- | --- | --- | --- |
| audio/DiscoFever.wav | 12990 | 0 | zero_hash_skipped_by_current_scanner |
| audio/LightningGuitar.wav | 12992 | 2528688062 | eligible_if_live_metadata_and_cdn_available |
| audio/centaurlegs.wav | 13120 | 0 | zero_hash_skipped_by_current_scanner |
| audio/lala_theme.wav | 13188 | 0 | zero_hash_skipped_by_current_scanner |
| audio/ogg/thriller.ogg | 12778 | 0 | zero_hash_skipped_by_current_scanner |
| audio/spell.wav | 10654,11136 | 0 | zero_hash_skipped_by_current_scanner |

Evidence: web-port commit 6692a8ed6bda9864f9d63d3a6d07743b5d6e94be, `reconstructed/src/network/cdn_update.cpp` (nonzero hash gate and case-sensitive mp3-to-ogg replacement), `reconstructed/src/network/cdn_downloader.cpp` (configured host/path, download validation and cache storage), `web/audio.js` (cache-first load and missing-file error handling), and `analysis/osgt_403_cdn_profile.md` (historically observed OSGT CDN host/prefix). No direct live server response or 4.03 bytes for these six paths have been verified in this follow-up. Other supplied folders, a trusted external APK/cache or updated live metadata may resolve these paths later. A nonzero hash allows a missing file to be queued; five zero-hash paths are skipped by the current scanner with the pinned root database, so login alone is not guaranteed to restore them. Do not bypass the hash gate or substitute sounds merely to close the report. These are unresolved resource availability questions, not demonstrated decoder failures. Revisit when live metadata/cache or additional original evidence is available.

Client-side batch status: complete within the supplied audio archive scope; proceed to game.zip. Keep the full cumulative inventory and earlier checkpoints. No change to native or web-port source branches.
