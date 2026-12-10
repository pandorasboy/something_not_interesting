# Unsupported-word extension priorities — 2026-12-10

## Provenance

Derived from successful whole-native catalog run **48462275209**, artifact **16361053703**, ZIP SHA-256 `7b66d73745a6cdb9937ebcb37d8693d65cc47e9dfb67f36c4386ccc11b89b2ff`. Original ELF SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.

The artifact's `short-unsupported-words.tsv` contains 61,220 distinct 32-bit words. Its `sole_distinct_word_blocker_entries` field counts entries whose cataloged unsupported instruction set contains only that one distinct word. It does not imply the entry is otherwise semantically recoverable or has a trustworthy function boundary.

## Family totals

| Unsupported family | Distinct words | Occurrences | Affected entries | Sole-word-blocker entries |
|---|---:|---:|---:|---:|
| Direct call | 59,732 | 61,005 | — | 6,728 |
| FP/SIMD compute | 1,421 | 5,339 | — | 58 |
| Indirect call | 17 | 1,582 | — | 237 |
| Indirect jump | 12 | 743 | — | 100 |
| Integer memory | 12 | 12 | — | 3 |
| FP/SIMD memory | 22 | 33 | — | 0 |
| Other encoding | 4 | 25 | — | 0 |

The family rows are word-level totals; affected-entry counts overlap across distinct words and are intentionally not summed. The artifact summary separately records 7,126 entries with one distinct unsupported word across all families.

## High-leverage implementation candidates

1. **Indirect-call register forms:** only 17 distinct words account for 1,582 occurrences and 237 sole-word-blocker entries. Decode the register target and link-register effects first, but do not assume the callee is closed or that its ABI is known.
2. **Indirect-jump register forms:** 12 distinct words, 743 occurrences, 100 sole-word-blocker entries. Distinguish tail transfer from computed intra-function control flow using the surrounding CFG and return behavior; instruction identity alone is insufficient.
3. **Direct-call family:** 59,732 distinct words largely reflect immediate displacement variation. A parameterized decoder can normalize the encoding, but modeling BL alone is not enough: preserve PC/link effects, call target, caller-saved state assumptions, stack arguments and return behavior. The catalog's direct edges are explicitly candidate references, not a proven complete call graph.
4. **FP/SIMD compute:** 1,421 distinct words but only 58 sole-word-blocker entries. This is a broader extension surface; prioritize by instruction family and operand semantics, and require independent vector/FP oracle cases before promotion.

## Verification and promotion gates

- Add decoder unit tests for each encoding class, including reserved and malformed forms.
- Compare register, NZCV, PC, LR, memory and vector state against the independent ARM64 oracle.
- For calls, use explicit bounded callee models and report unresolved external/indirect targets; never silently treat them as no-ops.
- Promote a function only when its complete execution path and required oracle cases pass. Keep pseudocode, machine effects, independent machine verification, semantic adapters and ABI integration as separate evidence labels.

This report changes prioritization only. It adds no instruction support, function model, semantic model or coverage credit.
