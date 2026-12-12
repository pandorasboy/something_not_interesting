# Asset current checkpoint

Batch 001: audio.zip, original external input, branch assets-4.03. Native base dd2d6b124cd593407d21222f6b5a6780907e369b; web snapshot 6692a8ed6bda9864f9d63d3a6d07743b5d6e94be. Both recursive trees inspected (782 native and 3482 web entries); source inspection scoped to asset/audio integration, not every source file.

- 549 files, 56,423,146 uncompressed bytes, all CRC and FFmpeg full decode passed. 496 WAV (PCM), 53 Ogg Vorbis. No path/case collisions. Three mixed-case filenames preserved.
- Root items.dat decoded as full Legacy v5, 16116 dense IDs, exact EOF 1756076. 339 extra_file audio references; 332 resolve after case-sensitive global mp3-to-ogg replacement; 7 absent in supplied audio. 30 note item IDs, 420 staff rows; 0 absent note rows. 6 unique missing paths. No CDN status inferred.
- ASSET_INVENTORY.tsv is the exact path index. Full size/CRC/SHA-256 manifest regenerated from pinned archive; digest 8e8bdd22066d06dc0241f5f0744babfb7ea20d24ae51c72abf1f2b784db6cb2a. Full table retained outside Git in this session; no original binaries committed.
- Existing web/audio.js loads cache first then /assets; CMake preloads GT_WEB_ASSETS_DIR. Existing backend uses WebAudio decode, not an RTTEX-style audio wrapper. No new decoder indicated by observed PCM/Vorbis data. Browser compatibility, actual playback, cache collisions and live world behaviour unverified.
- Native audio.cpp models gain and Android bridge semantics; music.cpp models music scan/tempo, not decoding. Web music_notes_403.cpp and world_renderer.cpp define note path selection. Preserve existing web logic rather than reimplement it.
- Texture, pet, animation, particle, weather and fonts: not validated from this audio-only input. Full item-to-texture mapping deferred to relevant resource batches. Existing rttex.cpp/rtfont.cpp and avatar/weather/particle models are candidate evidence, not verified coverage.
