# Repeated machine-body template triage — 2026-12-10

## Source artifact

Derived from whole-native catalog artifact **16327758984**, workflow run **48393821722**, whose SHA-256 digest is `387d4076ca33100b2fd541e0a9693025a1a0f3aeec0b9963ce0fc59073af00c6`. The catalog pins the original ELF SHA-256 and exact baseline export. These are exact accepted-body hash groups from `bulk-patterns.tsv`; the hash is an inventory key, not a recovered source template or symbol identity.

## Distribution

| Metric | Count |
|---|---:|
| Repeated exact supported-body groups | 564 |
| Dynamic entries in those groups | 7,588 |
| Groups with any semantic-missing entry | 383 |
| Semantic-missing entries within repeated groups | 3,493 |
| Entries already carrying a semantic model within those groups | 4,095 |
| Entries in groups lacking a machine model | 0 |

All 7,588 entries are already machine modeled in this artifact. Therefore repeated-body work is primarily a **semantic/template reuse** opportunity, not new machine-lift coverage. Across 564 groups, 3,493 entries still lack a semantic model. The same instruction body does not imply the same C++ type, member, signature, ownership, or class layout.

Group-size distribution:

| Entries per exact body | Groups |
|---|---:|
| 2–4 | 447 |
| 5–9 | 51 |
| 10–49 | 39 |
| 50–99 | 12 |
| 100+ | 15 |

## Largest groups

The following entries are exact SHA-256 body-group keys and catalog counts. Addresses remain in the artifact's exact `bulk-patterns.tsv` manifest; this table intentionally does not replace that manifest.

| Exact body hash | Entries | Semantic missing |
|---|---:|---:|
| `d4a9901c0c32b5d8f72fa768ce8b083996b8e4ad7e80b62a5dcbd5294aeb081d` | 1,113 | 185 |
| `110f46b5b35c069160560c6ad6786f647dd44e8760a52a46fc22dbbcd7630b91` | 805 | 738 |
| `b98c7972dd2e137b3b6ea33a7cc5eb3216beb58a6c308a3276c3179fb708847c` | 626 | 28 |
| `9fb52d6e9000768d5b39d1635bc0c286393e4b598343de875bd166905a593a2c` | 428 | 428 |
| `e2af8d71d9b2a5017f79b54d5b2d06e090289d297b71ee87f565cb3c8ea49b90` | 246 | 0 |
| `999ec2f940f0bb79dd497be80397293a9b3e1d05d5ad687c69350ae675c3acfb` | 241 | 22 |
| `d53e8c59aa22c23dbfc99dd98e5e02cf4ba052a2905b2991bfe1edff9c0b9efa` | 223 | 223 |
| `340fb0796c5e04c3ebb714e5f047c9474b16e36d16e0657449801e4e3fb017bc` | 200 | 27 |
| `5e38053ee3400af4ee9d7c9fb66cafdf49a3a9374b0b405533032282038d7b03` | 182 | 101 |
| `ed86e0b2911b6a4e9edfa1a48e9544ba115299466a1992e2370619d8ce8e29fc` | 151 | 21 |

## Safe template-recovery procedure

1. Read the exact per-address rows and symbol names from `native-functions.tsv`; preserve every address in a generated manifest.
2. Partition each exact-body group by independently established signature evidence, symbol spelling, section/range provenance, call/dependency context, relocation use, and known field offsets. Treat symbol spelling as a hint only.
3. Build a single machine-effect template only where exact body hashes and machine-model evidence agree. Preserve address-specific PC-relative context and any other excluded contextual effects.
4. Generate candidate semantic adapters with unknown types and fields explicitly represented as unresolved. Do not copy semantic names from one member to another based on body equality.
5. Compile and compare each candidate against the native oracle for both required fixture cases. Promote each address independently only after its own semantic evidence and tests pass.

The largest useful first targets are the 805-entry group with 738 semantic-missing entries and the 428-entry group with all 428 semantic-missing. Their high missing ratios make them prioritization candidates, not evidence that the entries share a high-level operation.

No new machine or semantic model is promoted by this analysis. It is an exact artifact-derived queue for a later implementation pass.
