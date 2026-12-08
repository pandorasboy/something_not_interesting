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
| Manual instruction-level reconstruction | 15 entry addresses reviewed: 9 in audio-renderer-001.md, 6 in audio-renderer-002.md |
| Full Ghidra analysis and pseudocode export | Not run; Ghidra unavailable in current execution environment |
| Ghidra exporter | Starter script added, not tested against Ghidra |
| Cross-references, class layouts, full C++ reconstruction | Not completed |
| Runtime validation | Not performed |

## Batch 002 checkpoint

See [manual/audio-renderer-002.md](manual/audio-renderer-002.md). Six additional normal-path bodies have been lifted directly from ARM64 assembly, including all main branches, observed constants and known calls. Runtime/ABI integration and unusual floating-point inputs have not been validated. This is manual semantic decompilation, not automated Ghidra output or compilable original source.

| Function | ELF VA | Bytes | State |
|---|---:|---:|---|
| WorldRenderer::OnUpdate | 0xd6c210 | 1424 | Lifted; unresolved field names and types |
| GameLogicComponent::PlaySoundAsMusic | 0xbdeab8 | 948 | Lifted; Android vtable targets verified |
| WorldRenderer::FindMusic | 0xd6be68 | 508 | Lifted; item ID predicate and scan order recovered |
| WorldRenderer::CalculateSongEnds | 0xd6c064 | 220 | Lifted; tempo formula and layout evidence |
| AudioManagerAndroid::SetVol | 0x9f1030 | 260 | Lifted; JNI target and sentinel handling |
| AudioManagerAndroid::SetMusicVol | 0x9f1134 | 188 | Lifted; JNI target and gain fields |

## Next resume task

Continue with WorldRenderer::AdvanceSong (0xd699e4, 9348 bytes); divide its control flow into staff traversal, tile classification, note dispatch and state mutation, verifying rather than assuming these stages. Then lift AudioManagerAndroid::Preload (0x9ee918, 3764 bytes) and Play (0x9ef7cc, 4332 bytes). Cross-check field names against existing headers. The exact binary is still required; its hash was reverified in batch 002. Ghidra is unavailable and an attempted GitHub download failed DNS resolution. No automated export was performed. Update this checkpoint after each batch.

## Automated full-decompilation milestone (runner setup)

Added a GitHub Actions workflow for headless Ghidra 12.1.4, a genuine AArch64 fixture smoke test, SHA-256-gated input download, per-function export checkpoints, exact coverage accounting and compressed artifacts. This supersedes manual tiny batches as the primary approach. The workflow requires the repository Actions secret GT403_BINARY_URL to provide a runner-accessible authorized copy of the exact ELF. The public repository does not contain the original library, and the local chat upload is not directly transferable to the hosted runner through the available GitHub connector. Full export is therefore blocked until the secret is configured. No full-binary results or smoke-test success are claimed until the GitHub run is inspected. See README for invocation, output visibility and retention.
