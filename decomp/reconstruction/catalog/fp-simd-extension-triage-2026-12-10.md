# FP/SIMD extension triage — 2026-12-10

## Provenance

Derived from successful whole-native catalog workflow run 48469003766 (run 49), artifact 16364943021 (gt403-native-catalog). Downloaded ZIP SHA-256 independently checked: 80c03a68a547fb16fa0539786f442d7d3dae80b6ba1e64f1e199bd17e3f17133. The catalog summary binds this inventory to original ELF SHA-256 594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52 and baseline artifact 16220482986. The catalog workflow and semantic regression workflow both completed successfully on the inspected branch head.

This is diagnostic analysis of exact unsupported instruction words. It does not promote machine models, infer source types, or establish that a word is safe to add to the lifter.

## Current verified coverage (same artifact)

- Native .text entries: **57,572**; distinct defined dynamic starts: **48,120**.
- Machine-effect lifts: **15,186**.
- Unique deduplicated modeled dynamic starts: **15,346 / 48,120 (31.89%)**.
- Independently verified machine models: **14,511**, each passing both recorded native cases.
- Compiled/native oracle comparisons: **29,198 cases**.
- Named semantic models excluding standard-library helpers: **1,372 / 48,120 (2.85%)**.
- Standard-library helper models are separately counted (3,422); do not add semantic counts to machine counts.
- No ABI integration or complete runtime equivalence is established.

## Unsupported-word distribution

The catalog's short-unsupported-word manifest contains **61,220 distinct words**. Family totals below are computed from that exact manifest. The sole column sums per-word sole-distinct-word-blocker incidences; entries can occur under more than one word, so this is not a deduplicated function count.

| Family | Distinct words | Word occurrences | Sole-blocker incidences |
|---|---:|---:|---:|
| FP/SIMD compute | 1,421 | 5,339 | 58 |
| FP/SIMD memory | 22 | 33 | 0 |
| Integer memory | 12 | 12 | 3 |
| Indirect call | 17 | 1,582 | 237 |
| Indirect jump | 12 | 743 | 100 |
| Other encoding | 4 | 25 | 0 |

Inventory-wide unsupported-family occurrences are a different measure: 55,256 FP/SIMD-compute and 361 FP/SIMD-memory occurrences across unmodeled entries, alongside 286,412 direct-call, 16,015 indirect-call, and 1,158 indirect-jump occurrences. These counts overlap functions and must not be summed into unique-function coverage.

## Highest-frequency exact FP/SIMD compute words

| Exact word | Occurrences | Affected entries | Sole-word blockers |
|---|---:|---:|---:|
| 1e212800 | 156 | 123 | 1 |
| 1e612800 | 152 | 130 | 0 |
| 1e202008 | 140 | 108 | 15 |
| 1e212000 | 123 | 79 | 6 |
| 1e602000 | 119 | 113 | 0 |
| 1e61c020 | 119 | 113 | 0 |
| 1e22c001 | 108 | 102 | 0 |
| 1e220100 | 103 | 91 | 1 |
| 1e210800 | 101 | 85 | 2 |
| 1e380008 | 70 | 48 | 12 |
| 2e21dc00 | 68 | 59 | 2 |
| 1e220800 | 58 | 55 | 0 |

These are exact encoded words, not mnemonic claims. Similar-looking words may be register/immediate variants of a smaller opcode family, but that relationship must be established by decoder masks and independently checked against every word's fields before implementation.

## Prioritized implementation and validation plan

1. Start with the exact high-frequency scalar FP encodings above. Add a decoder-family report that groups words by candidate fixed-bit mask, then validate each proposed mask against every word in the group and negative near-neighbor encodings. Do not select a mask from frequency alone.
2. Keep scalar FP and Advanced SIMD separate. The leaf pipeline has a distinct SIMD lifter; scalar FP additions must not silently inherit vector register or lane semantics. Record FPCR/FPSR effects and rounding assumptions explicitly.
3. Use the 58 sole-word-blocker incidences only as a shortlist. Recompute the deduplicated candidate address set from automation-inventory.tsv after exact mask validation; a single added instruction can still leave a function blocked by control flow, extent, calls, or another unsupported word.
4. For every accepted candidate, require exact extent, generated C++ compilation, at least two independent native AArch64 oracle seeds, and compiled-C++ state/memory comparison. Compare full GPR, NZCV, FP/SIMD state, FPCR/FPSR, and successful memory effects where the harness observes them. Preserve skips for non-modelable addresses rather than converting them into passes.
5. Promote only exact address manifests that pass existing retention gates. Rebuild the whole catalog and deduplicate by dynamic start; do not count repeated bodies, helper aliases, or multiple evidence classes as extra addresses.

## Boundaries

The 1,421 distinct FP/SIMD compute words are a candidate decoder workload, not 1,421 instructions or 1,421 functions. The 5,339 occurrences and 4,902 affected-entry incidences overlap. No word in this report is claimed newly supported, independently executed, or promoted. Coverage remains **31.89% modeled dynamic-entry coverage**, not complete native C++ source, ABI-compatible integration, or runtime equivalence.
