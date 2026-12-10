# Whole native reconstruction inventory

> **Current catalog and resume:** [../../CURRENT_CHECKPOINT.md](../../CURRENT_CHECKPOINT.md) is the concise current verified run/artifact/digest and next queue. [../../RECOVERY_HANDOFF.md](../../RECOVERY_HANDOFF.md) is the evidence history. The full pinned input map and exact build invocation live in [../../../.github/workflows/reconstruction-catalog.yml](../../../.github/workflows/reconstruction-catalog.yml); do not substitute older numeric examples in this README for the current checkpoint. See [../../../AGENTS.md](../../../AGENTS.md) for agent-independent verification and handoff rules.

The catalog joins the verified original ELF, the pinned baseline export, the completed control-flow summary and the independently tested native leaf source artifact. Every .text entry is tracked by exact ELF and Ghidra address. Original and candidate C paths remain separate; nothing is automatically promoted.

Direct BL and possible B tail-reference edges are decoded from baseline Ghidra-assigned ranges. They are incomplete candidate dependencies: indirect calls and unresolved instruction ranges are not recovered by this pass, and assigned ranges can include data or inaccurate boundaries. Strongly connected components and leaf-first dependency depth aid reconstruction ordering; do not treat them as proven native call graphs.

Outputs:

- native-functions.tsv: all 57,572 native .text entry records, original and candidate evidence paths, machine and semantic model status, dependency metrics.
- direct-edges.tsv: direct branch/call candidates, including linkage entries and unknown targets.
- scope-inventory.tsv: class/namespace-like grouping derived from symbol spelling.
- reconstruction-queue.tsv: remaining named-source work, ordered by evidence and dependency depth.
- next-evidence-batch.tsv and evidence/: 100 bounded native entry evidence bundles, starting with AdvanceSong, Preload and Play; exact original symbol-range disassembly and available pseudocode.
- catalog-summary.json: exact counts and deduplicated model overlap; never a source-equivalence percentage.

Source generation and semantic reconstruction use separate counts. Original artifacts are immutable. The workflow never uploads the original ELF or a Ghidra database. Artifact IDs are deliberately pinned to known runs; update them only after verification. Save durable copies before the Actions retention period expires.

## Automated reconstruction triage

The inventory pass examines every native catalog entry, using exact nonoverlapping dynamic-symbol extents when the hash-verified ELF is available. It produces `automation-inventory.tsv` (instruction family counts, unsupported encoding families, branches, dependency metrics, symbol-spelling hints and recommended reconstruction route), `bulk-patterns.tsv` (exact identical whitelist-accepted bodies and their individual addresses), and `automation-summary.json`. Identical instruction words are only a candidate for shared implementation, not proof of equal source types or ABI. Unnamed entries and disputed extents remain separate. No Ghidra rerun or automatic semantic promotion.

The previous catalog (artifact 16274605097) was classified locally in catalog-only mode: 55,038 native entries lacked either model, including 45,586 defined dynamic starts. The 9,452 entries without dynamic extents require boundary/type review. Of the remainder, 35,947 have extents of at most 256 bytes; 7,838 have extents 257–1024 bytes and 1,801 exceed 1024. Symbol spelling identifies candidate constructors, destructors, operators, and accessors; these are hints, not verified declarations. The runner's exact ELF classification provides the instruction-level breakdown.

The `short-unsupported-words.tsv` output ranks unsupported exact instruction words in remaining defined extents at most 256 bytes by affected addresses and sole distinct unsupported-word blockers. The latter requires a terminal RET, but may still contain invalid control flow or other limitations. Exact words are evidence for decoder prioritization, not inferred instruction families or reconstructed source.

The catalog now records direct compiled/native oracle case counts when the pinned leaf artifact contains a successful exact native fixture replay result. Standard-library non-owning helper models are labeled separately from other named semantic models; all are deduplicated by native address and neither category implies native ABI compatibility.

PC-relative supported bodies use explicit code-base context and modeled memory. They are excluded from location-independent repeated-pattern groups, since identical instruction words at distinct native addresses can resolve different locations. Budget-exhausted native prefixes are tracked separately and never inflate completed-return case counts.

The optional closed-call artifact contains text roots whose complete acyclic call chains have passed exact native trace/state replay under explicit local JUMP_SLOT binding. Catalog rows use `machine_lift=closed_call_local_binding` for these roots and record depth, expanded instruction bound and local-binding status; `leaf_machine_lifts` keeps the prior leaf-only denominator separate. PLT stubs are dependencies, not new text coverage. Matching a defined ELF symbol is not a guarantee of actual process-loader binding or ABI equivalence.

Expanded closed-call models distinguish `closed_call_bound_kind=static_expanded_upper_bound` for acyclic instruction expansion from `dynamic_execution_cap` for loop-containing closures. The latter is a runtime limit, not a proof of termination. Only completed native cases are counted for these roots.

The call-pipeline artifact also contains standalone guarded FP roots. The catalog labels these separately as `guarded_fp_standalone`, records `guarded_fp_domain` and distinguishes actual call roots from the whole pipeline. FP-containing call roots carry the guarded-FP suffix and local binding separately. FP scope is default FPCR, zero or normal finite values, and cumulative IXC only; native pre/post guards and host C++ guards reject other cases. Summary exposes counts with both conditional scopes excluded.

Immutable ELF data evidence (optional `--elf-data`) rechecks native fixture overlays against the original file and verified relocation-free read-only sections; counts 80 existing leaf models as separately data-backed, not new roots. Optional `--virtual` imports only independently verified conditional primary-vtable roots, validates exact relocation evidence and closure, records `virtual_primary_vtable` and `virtual_dispatch_sites`, and keeps those roots outside unconditional coverage. Full native process data and polymorphic dispatch remain unresolved.

The immutable property semantic pass uses the verified original immutable-data artifact and exact complete decoded bodies to recover named scalar, raw-pair and initializer properties. The C++ replay compares independent native outputs from both load biases, not reconstructed expectations; promoted addresses must be in the data-backed leaf set. Neither coordinate/enum types nor complete object layout is inferred.

Core game field models (`CoreReadModel::` and `CoreWriteModel::`) use exact complete leaf symbol bodies, native-captured return words and write sets. Catalog labels them separately, requires both-case leaf verification, and counts each address once. Their memory interface is independent of the synthetic fixture backing store; no class extent, pointer ownership, or full ABI is asserted.

Non-owning library helpers (`NonOwningHelperModel::`) are included in standard-library/helper semantic counts and independently labeled in summary. Their exact original body and native return-channel evidence distinguish allocator reference and pointer/iterator access from actual object lifetime management. The captured stack spill is machine evidence, not a source-level side effect.

Named ItemInfo scalar predicates (`ItemIdPredicates::`) have exact original word-hash pins and independent exhaustive 16-bit-domain plus boundary-value semantic replay; catalog requires prior both-case leaf verification and labels them separately. Targeted exhaustive semantic fixture counts do not augment the machine-effect differential case count.

Library query models (`LibraryQueryModel::`) preserve exact allocator limits, pair reference addresses, null deleter query and stored-pointer comparisons, without allocation/lifetime semantics. Separate summary count and both-case leaf requirement; exact manifest replay adds four guarded original native cases per address. RTTI and secondary-slot metadata are separate static evidence, never counted as machine or semantic coverage.

Font/particle models (`FontLineHeightModel::`, `ParticleModel::`) preserve the observed signed-field conversion, FP32 rounding/truncation, cumulative IXC and field effects under the guarded ordinary FP domain. Catalog requires two full-state call oracle cases and labels them separately; additional semantic replay cases do not augment the machine differential count.

Vector query models (`VectorQueryModel::`) preserve raw index-address arithmetic and exact short-circuit component comparison, including the guarded ordinary FP comparison domain and signed-zero equality. Existing native/compiled machine evidence must cover each model in two cases; targeted replay exercises every original instruction and compares exact component read sets. The catalog counts each address once.

The math rounding and library state batches add exact named models only where two-case machine evidence already exists. `MathRoundingModel::` has guarded floating semantics and exact intermediate precision; `LibraryStateModel::` is classified as library/helper (including async job Step copies). Native overlap fixtures test raw memory effects rather than object lifetimes. Separate counts and exact-manifest replay gates are enforced.

Avatar/camera field models preserve exact raw field effects, cross-object links, signed clothing indexing and sequential overlapping copies. Indexed FP method models preserve observed matrix/vector/particle arithmetic and output memory behavior under the guarded ordinary FP domain. Their catalog categories require prior two-case machine evidence and their workflows enforce exact promoted-manifest replay. Neither category implies a reconstructed class layout or aggregate ABI.

World and Avatar state models preserve reviewed conditional and modular field effects, exact asymmetric flag offsets, short-circuit predicates, and raw copy order. Catalog requires two full-state machine cases; additional targeted native fixtures verify all original instructions are reached and compare ordered byte-level access events and complete memory. These are byte-access contracts, not reconstructed ABI or ownership semantics.

Guarded FP actual-file-data evidence is separate from previous leaf immutable-data evidence. `--fp-data` consumes a pinned standalone guarded call replay artifact and independently checks original code hashes, identical closed roots, both load biases, exact immutable original bytes (ELF section/relocation checks), observed read sets and write exclusion. `guarded_fp_immutable_data_verified` and `guarded_fp_immutable_data_read_bytes` are separate columns; aggregate actual-data counts do not increase machine-model or named-semantic coverage.

Immutable named math and pixel-unpack models require the original guarded FP actual-data verification dimension, not just ordinary two-case machine evidence. The two exact promoted-manifest gates independently re-execute original bodies with the original immutable bytes and compare targeted return, memory, read/write and cumulative IXC contracts. Pixel functions remain separate from the existing standard-library helper classification.

The extended leaf extent batch admits exact aligned nonoverlapping 260–1024-byte standalone bodies under the unchanged decoder and loop budget. Catalog import verifies the original bytes and exact native symbol extent for every extended leaf record plus its prior retention artifact. Counts explicitly distinguish two completed native cases, one, zero, and separate execution-budget prefixes. A generated model with no complete native case is not runtime-verified. The short-inventory histogram remains scoped to extents at most 256 bytes. Older call/semantic evidence remains independently pinned rather than silently changing dependency closure.


## CL_Vec2 scalar arithmetic semantic replay

The `VectorArithmeticModel::` entries are separately verified named semantic reconstructions, not general leaf machine lifts. Their exact original bodies are executed under AArch64 emulation and compared with compiled C++ over 16 cases per function. The admitted domain is FPCR=0, finite normal values and signed zeros, with cumulative FPSR.IXC only. The scalar dot result is compared in D0's low lane; no ABI or unused high-lane claim is made. The in-place multiply model records mutation only and does not infer the original operator return type. See `vector-arithmetic-semantic-batch-2026-12-10.md` and `vector-arithmetic-evidence.tsv`.


## CL_Vec2 arithmetic semantic replay

Five named vector arithmetic functions were promoted after exact-ELF Unicorn execution and compiled C++ replay: both double dot overloads, double component-wise multiplication, and float/double in-place component multiplication. Each has 16 native cases; all 80 compiled comparisons passed. The dedicated artifact is pinned in the catalog workflow and validated by `build.py`. These are semantic source models only; they do not add machine lifts or assert original ABI/layout. The admitted FP domain is FPCR=0, finite normal values/signed zeros, and cumulative FPSR.IXC only. Per-address evidence is in `vector-arithmetic-evidence.tsv`.


## CL_Vec2 geometry semantic replay

Five further named functions were promoted after exact-ELF AArch64 emulation and compiled C++ replay: both double `round` overloads, float/double `length()`, and the float-from-double-point constructor. Each has 16 native cases; all 80 compiled output comparisons passed. FPSR.IXC was compared for the 32 length/conversion cases; round output bits were checked without treating host floor exception signaling as an FPSR oracle. Length models exclude the native NaN-only external sqrt fallback. These semantic models add no machine-lift credit and make no original ABI/layout claim. See `vector-geometry-semantic-batch-2026-12-10.md` and `vector-geometry-evidence.tsv`.


## CL_Vec2 integer point-conversion semantic replay

Twelve integer-vector constructors were promoted after exact-ELF native emulation and compiled C++ replay: signed/unsigned 32-bit, 16-bit and 8-bit outputs, each from float and double point components. Each has 16 native fixtures; all 192 output comparisons passed. The models preserve the original add-half, FCVTMS/FCVTMU, and 32/16/8-bit store behavior within representable destination ranges. Native saturation/out-of-range behavior and ABI/layout claims are excluded. See `vector-point-conversion-semantic-batch-2026-12-10.md` and `vector-point-conversion-evidence.tsv`.


### CL_Vec2 distance semantic replay

Float and double `CL_Vec2::distance` overloads were added to the geometry semantic batch. Each has 16 exact-native fixtures; all 32 native cases and compiled C++ output comparisons passed, including FPSR.IXC comparison. The finite-only model covers component subtraction, squaring, summation and square root. The NaN-only external sqrt fallback is excluded. Combined geometry evidence now covers seven functions and 112 cases, artifact `16382701367`. No machine-lift or ABI credit is claimed.


### CL_Vec2 integer length semantic replay

Six integer-vector length overloads were promoted: signed/unsigned 32-bit, signed/unsigned 16-bit, and byte/char. Each has 16 exact-native fixtures; all 96 native executions and compiled C++ output comparisons passed. The native sequence uses 32-bit MUL/MADD, converts the sum to binary32 then binary64, computes square root, adds 0.5 and converts to W0. The byte and char bodies both use zero-extending LDRB semantics. Inputs are bounded to avoid 32-bit square/sum overflow and to keep the sum at or below 2^24 so the binary32 conversion is exact. FPSR.IXC host comparison is not claimed. No machine-lift or ABI credit is added.


### CL_Vec2 integer distance semantic replay

Six integer/byte/short distance overloads were promoted: signed/unsigned 32-bit, signed/unsigned 16-bit, and byte/char. Each has 16 exact-native fixtures; all 96 original-body executions and compiled C++ output comparisons passed. The bounded models preserve 32-bit lane subtraction, signed/unsigned binary32 conversion, binary32 squaring and summation, binary64 square root, addition of 0.5 and integer conversion. Deltas are constrained to +/-2048; unsigned 32-bit underflow/wrap cases are excluded. FPSR.IXC host comparison is not claimed. No machine-lift or ABI credit is added.


### CL_Vec2 float and double normalize semantic replay

The in-place float and double `CL_Vec2::normalize()` bodies were promoted after exact-ELF AArch64 emulation and compiled C++ replay. Each has 16 fixtures, including zero-vector early returns; all 32 native executions and compiled C++ output comparisons passed. The model preserves separate component squares, precision-specific sum and square root, zero-magnitude no-write behavior, and component-wise division. The NaN-only external sqrt fallback, subnormal and non-finite behavior are excluded. No machine-lift or ABI credit is added.


### CL_Vec2 signed and unsigned integer normalize semantic replay

The in-place `CL_Vec2<int>::normalize()` and `CL_Vec2<unsigned int>::normalize()` bodies were promoted after exact-ELF AArch64 emulation and compiled C++ replay. Each has 16 fixtures; all 32 native executions and compiled C++ output comparisons passed. The models preserve the 32-bit square/sum, source-specific signed/unsigned float conversion, binary64 square root and add-half divisor, zero-divisor no-write path, and signed/unsigned integer division. Inputs are bounded to avoid square/sum overflow and binary32 rounding. The NaN-only external sqrt fallback is excluded. No machine-lift or ABI credit is added.


### CL_Vec2 byte and short normalize semantic replay

Four in-place byte/short normalize overloads were promoted: char, unsigned char, short and unsigned short. Each has 16 exact-native fixtures; all 64 native executions and compiled C++ output comparisons passed. Both char overloads use zero-extending LDRB and share the unsigned-byte model; short uses sign-extending LDRSH and unsigned short uses LDRH. The bounded model preserves the 32-bit square/sum, binary32 conversion, binary64 square root and add-half divisor, and the appropriate signed/unsigned division and 8/16-bit stores. Overflow, NaN fallback, non-finite and subnormal cases are excluded. No machine-lift or ABI credit is added.

### CL_Vec2 const-source float/double normalization

Two const-source overloads passed 32 exact-native and compiled C++ output comparisons in workflow run 48512254489 (artifact 16385916885). The value model preserves finite/zero output bits; hidden-result ABI, exceptional floating-point paths and host FPSR equivalence are not claimed.

### Bulk-first recovery queue

Run `python3 decomp/reconstruction/catalog/bulk_plan.py --catalog <extracted-catalog> --out <plan>` to partition all remaining defined dynamic starts into deterministic batches of at most 100, grouped by scope and unsupported instruction families. Prefer the short straight-line and bounded local tiers, then short dependency candidates. The planner can run against a completed catalog without acquiring the ELF or rebuilding the catalog. Its candidate ranking is not verification or coverage credit. Run exact-native and compiled checks before promoting each batch; consolidate verified promotions before rebuilding the complete catalog. The `Reconstruction bulk candidate plan` workflow accepts a completed catalog run/artifact pair and publishes the queue independently.

### Bulk local guarded FP machine lifting

Run 2 of the bulk local FP workflow (48538150388, artifact 16402986524, ZIP SHA-256 0713957d958ca33ce2331bd371896019090f37a169375f8d6a49516d28dde3a9) considered 147 local candidates; 72 roots passed two exact-native and compiled C++ full-state/trace comparisons each. Initial memory is synthetic normal FP qwords, not immutable ELF data. All 72 roots are noncyclic and have no external calls or PC-relative operations. The remaining 75 are explicitly rejected. Catalog validation re-decodes exact ELF words and checks disjointness from prior machine and semantic rows. This is machine-lift credit only, not recovered C++ class or ABI credit.

### Incremental closed-root bulk replay

Run 48539473218 (artifact 16401343763; ZIP SHA-256 57f2dd3a8ee589aa6266ea53e74ba352c27f57b1726b93996f09f8e470e8dbe7) scanned the existing exact closed graph and found 1,381 previously unmodeled eligible roots up to 256 bytes. It tested the first 1,000 in extent/address order. All 187 accepted roots passed two original-body/compiled full-state and trace cases each with synthetic pointer-field fixtures (374 comparisons). Their closure contains 534 entries, including exact relocation-resolved PLT stubs; only the 187 new roots receive machine credit. 813 rejected roots retain per-profile diagnostics. The catalog independently checks exact text words, decoder output, closure, depth, bounds, PLT relocation bindings and disjointness. This does not recover actual object layouts, ABI, imports, or named source semantics.

The second partition (run 48540244682; artifact 16402038424, ZIP SHA-256 3b3c8749baf1444e7ef6d119a2a55b146db625ddfa2f9e8fcf4892788c0c922e) processed the remaining 381 eligible roots without repeating the first partition. It verified 168 roots and 336 complete native/compiled cases (164 pointer-field profiles, four normal FP profiles). Across both partitions, 1,381 candidates, 355 accepted roots, 710 complete comparisons, 1,026 rejected roots and 848 unique closure entries. The root partitions and rejection sets are disjoint. Closure-only entries do not receive new coverage credit.

### CL_Angle normalization

`CL_Angle::normalize()` and `normalize_180()` have 52 exact-body fixtures each. The original bodies execute their exact 16-byte `fmod` PLT stub, whose GOT slot and JUMP_SLOT relocation are verified before a synthetic binary64 callback supplies the import result. The compiled C++ model preserves widening of the binary32 period, `fmod`, binary32 narrowing, conditional adjustments, and unconditional FP add candidates that can affect `FPSR.IXC`. Inputs are restricted to the recorded 26 finite binary32 values (including signed zero) with `FPCR=0`; no machine-lift, full class-layout, loader or ABI claim is made. See [angle normalization evidence](angle-normalize-semantic-batch-2026-12-10.md).
