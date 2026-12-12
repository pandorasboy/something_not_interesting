# Batch 003 — interface dependencies and validation boundaries

Source pins: web 6692a8ed6bda9864f9d63d3a6d07743b5d6e94be, native dd2d6b124cd593407d21222f6b5a6780907e369b. See ITEM_ASSET_MAPPING.tsv for exact item extra fields and MISSING_ASSETS.tsv for absent paths. These are absence from supplied archive, not CDN availability. Existing CDN scanner requires nonzero declared hashes; no login/download tested. Do not alias missing interface paths or fabricate assets.

- main_menu.cpp loads four Century Gothic variants according to size; rtfont.cpp and rtfont.hpp model loading, glyphs, kerning, color escape codes, measure/draw; independent parser validates actual font structure. Actual C++ RtFont execution and browser/GPU drawing have not been tested. Ubisoft Sans runtime usage has not been established. Glyph records above byte range do not prove Unicode support: pinned draw implementation iterates unsigned bytes.
- HUD, menu, store, dialogs and inventory require full runtime integration; static source inspection is not exhaustive and dynamic paths may be server-supplied. No complete sprite-frame extraction or end-to-end UI tests.
- PSD composite decode only; layers not validated. Text scripts and currency table preserved as-is; Latin-1 mapping for byte inspection when UTF-8 fails, not a claim of original encoding or runtime repair. Currency table has 25 parsed records. No demonstrated consumer failure; defer until integration.

Do not block the next original asset folder on missing or dynamic interface resources. No proprietary bytes or decoded textures/fonts committed.

### Scoped interface source references

Six pinned UI source files scanned for quoted exact interface/ filenames (not an exhaustive runtime scan): 18 distinct paths, 18 present, 0 absent; 0 additional unique absent paths beyond item references. Consolidated INTERFACE.tsv now 838 rows, 81 distinct absent paths. Source locations and blob IDs in INTERFACE_RUNTIME_LITERALS.tsv. Main menu font loading uses regular/big and x2 variants; HUD game_icons uses 16x16 frames; settings store_buttons uses 256x128 frame setup. These are existing code evidence, not rendered-frame verification. No browser UI parity claim. Proceed to next archive.
