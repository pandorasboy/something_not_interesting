# Resume checkpoint — 2026-12-08

## Baseline

- Branch: decomp-4.03.
- QoL clean rollback commit: 8ec3cf20ec76b72ede6db6c2b66da5c366cc32b3.
- Source tree is identical to 8c03d697598a42a321dd8b7b329f0d373af24376 (verified GitHub comparison reports zero changed files).
- Keep existing QoL source and reconstruction headers separate from generated output.
- Input: user-uploaded libgrowtopia(1).so, identified by user as version 4.03. Version label not independently proven from metadata.
- Size: 31,481,784 bytes.
- SHA-256: 594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52.
- GNU build ID: af2541489ac87f44c49ee98d9cd4a002cabf1644.
- ELF64 little-endian AArch64 ET_DYN, stripped; Android API 21, NDK r17c build 4988734.
- ELF entry: 0x9a5840. .text VA 0x9a5840, size 0xe3a498. .dynsym present; no .symtab or DWARF debug sections.
- Dynamic FUNC entries: 56,054 total, 55,671 defined (all nonzero size), 383 undefined. Defined entries cover 48,120 distinct start addresses; aliases are not distinct functions.

## Progress

| Work | State |
|---|---|
| ELF fingerprint and dynamic symbol counts | Verified using readelf |
| QoL music optimization rollback | Verified identical source tree; no device build/test performed |
| Manual instruction-level reconstruction | 9 entry addresses reviewed in audio-renderer-001.md |
| Full Ghidra analysis and pseudocode export | Not run; Ghidra unavailable in current execution environment |
| Ghidra exporter | Starter script added, not tested against Ghidra |
| Cross-references, class layouts, full C++ reconstruction | Not completed |
| Runtime validation | Not performed |

## Next resume task

Obtain the exact ELF and Ghidra, run the inventory/export commands in README.md, retain the Ghidra project, and record actual discovered/completed/failed counts. Then review the following native functions against existing headers, not against the discarded optimization code:

| Function | ELF VA | Bytes |
|---|---:|---:|
| WorldRenderer::OnUpdate | 0xd6c210 | 1424 |
| WorldRenderer::AdvanceSong | 0xd699e4 | 9348 |
| GameLogicComponent::PlaySoundAsMusic | 0xbdeab8 | 948 |
| AudioManagerAndroid::Preload | 0x9ee918 | 3764 |
| AudioManagerAndroid::Play | 0x9ef7cc | 4332 |

These five entries are located by dynamic symbols only; bodies have not been fully reconstructed. Record new work as address-keyed batches and update this checkpoint. No full decompilation or binary upload has been claimed.
