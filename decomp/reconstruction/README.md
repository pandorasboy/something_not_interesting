# Growtopia 4.03 reconstruction — semantic batch 001

This independent C++17 library translates assembly-backed notes into buildable semantic models. It is not the original source, an ABI-compatible replacement library, a complete Android application, or a claim of behavioral equivalence. The original ELF and raw Ghidra exports are not included. QoL source and existing reconstruction headers remain untouched.

## Build and test

```sh
cmake -S decomp/reconstruction -B build/reconstruction -DCMAKE_BUILD_TYPE=Release
cmake --build build/reconstruction
ctest --test-dir build/reconstruction --output-on-failure
```

The fixtures exercise branch order, volume sentinels, signed handle conversion, state updates without JNI, menu attenuation, staff scanning order, item predicates, first/last column updates, tempo and cleared state. They are derived from the manual notes, not differential tests against the ELF. Host tests do not establish AArch64 ABI or JNI integration.

## Evidence and scope

Input SHA-256: `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`. Ghidra base is 0x100000. Addresses below are ELF VAs. Sources: [batch 001](../manual/audio-renderer-001.md), [batch 002](../manual/audio-renderer-002.md). No fresh disassembly was examined for this batch.

| Native entry | ELF VA | Implemented semantic model |
|---|---|---|
| AudioManagerAndroid::Init | 0x9ee298 | returns true |
| AudioManagerAndroid::SetPriority | 0x9f11f0 | no-op |
| AudioManagerAndroid::GetMusicChannel | 0x9f0974 | 64-bit handle |
| AudioManagerAndroid::GetMemoryUsed | 0x9f0d38 | returns zero |
| AudioManagerAndroid::Update | 0x9f08b8 | no-op |
| AudioManagerAndroid::SetVol | 0x9f1030 | volume routing and scaling |
| AudioManagerAndroid::SetMusicVol | 0x9f1134 | menu gain and bridge dispatch |
| WorldRenderer::FindMusic | 0xd6be68 | staff scan and predicates |
| WorldRenderer::CalculateSongEnds | 0xd6c064 | song state and tempo |

All nine above are semantic implementations with provisional C++ signatures. No native class size, offset, virtual slot or ownership is asserted by the model layout; the documented offsets identify evidence only. JNI class/method resolution and string lifetime are delegated to a bridge and not yet reproduced. Tile reads are value snapshots, not native pointer accesses; map/item bounds, concurrent changes and exceptional cases are not modeled. The float operations assume ordinary binary32 host semantics. No-op methods have no inferred return value.

## Next milestones

1. Preserve and inspect the actual Ghidra exports for AdvanceSong, Preload and Play; compare with ARM64 instructions before implementing.
2. Recover real class/struct layouts and dependency signatures; keep uncertain fields identified by offset.
3. Add Android AArch64 compilation and native fixture/differential tests against the authorized original.
4. Only promote independently verified components into an integrated replacement. Defer giant particle switch and probable PNG parser to their own modules.

## Recovery checkpoint

Run 48251230354 produced all seven shard archives and summary artifact 16262232972: 710/711 attempted; 708 C candidates plus one verified-target-set C candidate (Particle::Render, 296/296); one failed C export and one unattempted (ParticleEmitter::EmitParticle, native decompiler memory guard). Summary assertion correctly failed. Neither recovered instruction ranges nor C candidates are validated source. Keep baseline artifact 16220482986 and all shard artifacts intact. No rerun required to begin this semantic batch.

## Semantic batch 002

Six additional normal-path behaviors implemented from manual batches 001 and 002 and cross-checked against the downloaded baseline pseudocode (artifact 16220482986):

| Native entry | ELF VA | Scope |
|---|---|---|
| WorldRenderer::SetWorld | 0xd82a30 | observed world address storage |
| WorldRenderer::GetTileMap | 0xd67c94 | observed world address + 0x78 |
| WorldRenderer::CheckTileItemAndForceToAlwaysAnimate | 0xd854e0 | no-op |
| WorldRenderer::OnPostUIRender | 0xd80788 | no-op |
| GameLogicComponent::PlaySoundAsMusic | 0xbdeab8 | variant initialization, gain, dispatch order |
| WorldRenderer::OnUpdate | 0xd6c210 | normal-path renderer clocks, music, animation, subsystem call order |

All 15 manually reviewed entries now have buildable normal-path models, not proven ABI replacements. Calls with unresolved external implementations are explicitly delegated to bridge interfaces; no external behavior or class size is fabricated. OnUpdate assumes ordinary finite floats and collection sizes, and abstracts pointer dereference, vector copying, exception cleanup and list object retrieval. The original COW string and JNI details remain unimplemented. Host tests check state and call order but do not validate native runtime equivalence.

The original failed targeted C export was confirmed from summary attempts.tsv: Ghidra 01831e18, varnode hash error; ParticleEmitter remains unattempted. Both deferred.

The [bulk native leaf pipeline](leaf/README.md) is a separate machine-effect stage. First verified pass: 1,846 distinct dynamic .text addresses, 13,164 instruction bytes, 3,692 passing generated fixtures, run 48264100553 artifact 16264537635. This is not a named native C++ reconstruction percentage; deduplicate overlap with manually reviewed functions before counting.

## Semantic batch 003 — core, world and tile logic

61 additional native entry addresses modeled using exact original symbol-range disassembly from catalog artifact 16265124145 (run 48266088486). See catalog/semantic-addresses.tsv for the complete address mapping. Multiple CL_Vec2 template instantiations share width-specific index logic; no duplicate source-level methods are invented. The normal-path models preserve signed vs unsigned indexing, 32-bit modular index arithmetic, original one-past-end behavior in GetTileByMapIndexSafe, tile ID predicates, flag tests, callback ordering, and reloading state after callbacks. Unchecked native accessors assume valid input indices. UserMusicIsEnabled assumes valid extra data when a lock exists; the rendering predicate separately checks extra presence. No native vtable, class size or ABI is asserted. External routines are explicit callbacks, not fabricated implementations. Tests exercise representative branches and boundary cases, not differential native execution.

The 100-entry assembly evidence batch is durable in artifact 16265124145. Remaining large audio/song bodies and unresolved types require further review. All previous artifacts and source are preserved.

## Semantic batch 004

60 further native entry normal-path models, from catalog artifact 16266485510, inspected original.asm and relevant baseline.jsonl. Includes tile type tests, lock list mutations, weather cycles, map flag traversal, menu dispatch, renderer map-load and region drawing orchestration, music-note position tests, input tracking, audio control routing and vector conversions. Explicit preconditions: valid native vector bounds and indices, ordinary successful calls and no hidden concurrent modifications. Original unsigned timer comparisons, no additional bounds checks, call ordering, and raw conversion behavior are preserved where evidenced. Native JNI class/method resolution and actual game subsystems remain bridge dependencies. Narrow vector rounding entries record the observed W-register result rather than asserting the original ABI type. Independent host regression suite added. All 136 semantic-address entries remain provisional normal-path models, not original native class definitions. No claim is made that large AdvanceSong/Play/Preload bodies are complete; they remain queued for further evidence.

## Semantic batch 005

47 further original native entry models based on artifact 16266141032. Added tile extra growth and access list operations, weather selection, A* open-list selection, visual traversal, application lifecycle and input handling, renderer obelisk counting, and vector operations. Preserves native append behavior, unsigned caps, 11-byte touch count vs 12-slot reset, and repeated native dependency calls. Distinct LockCopy source/destination, valid vector storage, no concurrent mutation except explicit callback reloads, ordinary map dimensions and successful allocation are preconditions. Native allocation, signal machinery, platform ABI and dependency internals are not represented. Source models remain separate from the original exports. Added bounded extraction of audited original constants for pending Play/Preload and rendering functions; this does not execute or upload the original ELF.

### Native semantic batch 6

14 original entry models, including the normal execution paths of the 3,764-byte Preload and 4,332-byte Play bodies. Evidence: catalog artifact 16266141032 (full symbol disassembly and range candidates), constant extraction artifact 16266667541 (SHA-256-verified original ELF). Preserve the preload lookup/name asymmetry, repeated extension queries, music-only second MP3 extension change, disabled music state, signed playback handles, retry message, native pan amplification and frequency clamp. The JNI adapter, virtual overrides, native COW allocation/exception cleanup, and original ABI are not reconstructed. Verified follow-up constant extraction (run 48270308265) resolves frequency to sound_set_rate (IF)V and pan to sound_set_vol (IFF)V; tests check those method strings and signatures. Android execution still requires the adapter. Negative note-table indices outside the verified domain are explicitly rejected. Source models are independently testable, not proof of complete original game reconstruction.

### Native semantic batch 7

55 additional normal-path native entry models based on actual original.asm and baseline.jsonl in artifact 16267306564. Added modular signed/unsigned vector operations, map searches and rebuilding, tile flag and checksum updates, Variant tag-specific equality/subtraction and string state, application lifecycle callbacks, and audio cache initialization/deletion. FinalizeGrowth now models the original two tick reads, early type mask, countdown and ordinary growth, type-31 pet resource/sickness transitions, type-61 incubation, and type-55 paired accumulation. Verified constants come from original instructions; the Variant and growth jump dispatch mapping is corroborated by the baseline pseudocode. Host models retain explicit raw offsets and field names, use valid bounded storage and ordinary callback behavior, and omit native allocation/exception machinery. Variant shared callback ownership is a normal-path abstraction of the native shared signal, not a reconstruction of Boost internals or reference-count layout. String constructors/setters do not claim identical moved-from COW representation. The tile extra model does not assert native layout or semantics of unnamed fields. No original ELF or raw archive is committed. A future native oracle should verify the switch tables and boundary cases independently.

### Native semantic batch 8 — AdvanceSong

Normal-path source model of WorldRenderer::AdvanceSong (ELF 0xd699e4, 9,348 bytes). Reviewed original.asm and baseline.jsonl from artifact 16267306564: entry guard/lock and map dimensions d69a28–d69aa8; note dispatch d69acc–d69e04; foreground type 99 and PlaySuperMusic d69e04–d69e64; repeat markers d69e64–d69fb8; string construction and PlaySoundAsMusic d69e9c–d6a87c; loop and final cursor/region updates d69fbc–d69fc8 and d6b01c–d6b1b8. Models 30 playable background item IDs with exact note table from previous constant extraction, separate super-music and ordinary audio dispatch, 14-row scan, repeated global game-logic acquisition, repeat start/count storage in the same 112 bytes used by CalculateSongEnds, clamped repeat target, invalidation of later markers, wrapping and callback reloads. New test exhaustively classifies all 65,536 background IDs across 14 rows and checks representative sequence, repeat and state transition paths. Original string COW cleanup, exception handling, native pointer validity and Android ABI remain out of scope. Added exact ELF extraction and validation of note prefixes, suffix and background switch, plus retained Variant and growth jump tables for independent mapping review. This replaces the AdvanceSong placeholder in planning, not the existing renderer's virtual bridge, and is not native runtime equivalence.

### Native semantic batch 9

53 original entry models backed by artifact 16272167639. Float/double vector operations, tile timers, collision predicates, parent/cache state, map type/background/solar queries, rectangular and border fills, Variant copy and tagged addition, and app callbacks. Includes shared semantic implementations for duplicate native entry behaviors (dot and trade-menu closure). Preserves 32-bit modular timers, tile index truncation, effective-item vs physical foreground distinction, two item-manager reads in background searches, native rectangle traversal order, unsigned solar threshold, and the two notifications (with signal reload) in typed Variant::Set. The Variant copy constructor copies raw value storage without copying signal ownership. Explicit model preconditions: valid map dimensions/storage, bounded input rectangles and indices, ordinary successful dependencies and no concurrent mutation except the explicit callback reloads. Float NaN payload selection and native COW allocation/exception machinery are not asserted. Single callback signal abstraction does not replace Boost. The catalog no longer wastes evidence slots on already-modeled explicit targets. Additional exact ELF constants and jump tables are extracted for the next renderer/constructor batch; no line-of-sight implementation is counted until those constants are verified.

### Native semantic batch 10

11 additional original entry models backed by artifact 16272167639 and the verified constants workflow 48284721611. Ray traversal retains the initial map lookup even for zero steps, ignores collision on the original tile, checks changed tiles and excludes the endpoint. Tile/player visibility use short-circuit OR across four rays, ordered float range tests, and repeated native player/rectangle acquisition. Outside-map random positions retain the four independently extracted dispatch targets and invalid-side zero vector. World background orchestration captures the reloaded observer's draw callback before camera/app reads. OS queue models cover append, stable filtered copy and exact observed type/value construction for video, FPS, accelerometer and dimming messages. Ordinary bounded coordinates, valid object handles and successful normal-path dependencies are assumed. Host structs are not native layouts; unknown message fields and COW allocation/exception internals are not fabricated. Tests check call order, ray offsets, rejection/early-exit branches, all map side choices and queue copy/filter behavior. No runtime equivalence or ABI compatibility asserted.

### Bounded control-flow lifting checkpoint

Commit 98e82010aa6bcf8c029f3cc14d274a28510b41ff; leaf run 48287625049, artifact 16275101275 (ZIP SHA-256 9e825cd32b7f5217eacf0cabfd033f8c8e7d16bad2539e97e1d89acf5d93694c, independently checked after download). The exact input hash is unchanged. The lifter now supports internal forward B, CBZ/CBNZ and TBZ/TBNZ, early RET, BFM and EXTR, with a 256-byte exact-extent limit. All 4,922 generated C++ fixtures passed; independent AArch64 emulation verified both ordinary-memory cases for 2,430 of 2,461 models. The other 31 had non-modelable addresses in both cases. There are 235 additional models, 221 additionally verified, no removals, and 29 modeled functions with branches. Existing semantic test run 48287625022 passed. The current 317 named semantic models overlap 18 machine models, leaving 2,760 unique modeled dynamic addresses (5.74%); no new named semantic models, native ABI integration or application runtime equivalence claimed. The catalog is repinned to this validated leaf artifact. The new inventory classification is tested in catalog-only mode against artifact 16274605097; exact ELF scan awaits its workflow result. Original artifacts remain separate.

### Automated flag-dependent lifting and typed geometry promotion

- Flag-aware leaf commit b1dfe559c1978dd46de9c2ae03cd8f4aa3148d97, run 48288867839, artifact 16275926657 (downloaded ZIP SHA-256 63dffc59feae3c5c578a1d077f6406814bc1c29e5cae2076021db6ea123c601d). 2,757 machine-effect models, 5,514 C++ fixtures, 2,692 models independently passing both ARM64 emulator cases; 65 models skipped both cases for non-modelable addresses. No previous machine addresses removed. Additional NZCV, ADDS/SUBS, ANDS/BICS, conditional selects and B.cond; 203 functions with branch sites, 585 sites, 354 of 1,136 structural edges observed across successful oracle inputs (not exhaustive path validation). Semantic test run 48288867733 passed.
- Whole-inventory run 48288402048 and artifact 16275157311 (ZIP SHA-256 4b342d548dd3a5a0e4bc5275c1b710e8f686644ab3e1eed80c49e8fa1b72c01b) completed exact ELF classification for 57,572 native catalog entries, with 234 repeated accepted instruction patterns covering 1,914 entries at the preceding 2,461-model checkpoint. No Ghidra rerun. Latest catalog pinned to the newer verified leaf artifact in this commit.
- Geometry run 48290203642 on commit 15826e8b2ec904b53418ff821d444c1660fe3ac7, artifact 16274549276 (downloaded ZIP SHA-256 3aa793c9614250174b7336c9a00c8568c9d762afc12a50e208f99ebe82035c9c). Shared typed VectorModel and RectModel source implements vector initialization, same-type dimension conversions, point prefix copies, scalar reference initialization, assignment, component pointers, rectangle constructors and corner setters. The automated recognizer validates exact instruction words and byte dataflow, and independently executes every accepted address against four guarded ARM64 object inputs before compiling and testing the actual shared C++ code. All 844 native-derived C++ differential cases passed for 211 distinct new semantic addresses. Committed exact manifest; normalized added lines SHA-256 0e0fc2c88c0e70586fa95a8867562fc18fb339d5714c9fe1a8cc7027d134797c. Reverification now checks the promoted manifest exactly. Geometry storage is a host semantic model of observed fields, not a native ABI layout; ordinary disjoint valid source/destination objects are the proof domain. A const overload's native mutable-pointer spelling is preserved explicitly; mutation requires an underlying non-const object. No native ownership, vtable, class padding, calling convention or application runtime equivalence asserted.
- Combined address accounting: 528 named semantic models; 2,757 machine-effect models; 273 overlapping addresses, 3,012 unique modeled dynamic starts / 48,120 (6.26%). Higher-level semantic source coverage 1.10%; machine-effect coverage 5.73%; independently verified machine-effect coverage 5.59%. All 211 geometry addresses overlap existing machine models, so semantic promotion does not inflate the deduplicated total. Latest baseline catalog records 57,571/57,572 native text pseudocode exports; one failed entry remains. 45,108 dynamic starts lack either model, and 47,592 lack higher-level semantic models. Original artifacts and QoL code unchanged. Post-promotion manifest verification and catalog rebuild pending at commit creation.

### Indexed-memory and full-register/stack machine lifting milestone

- Commit 63716fc16015467781ee55cbc47af1c1dc7ad1ac; run 48291567946; artifact 16277096851; downloaded ZIP SHA-256 faff9162a4e8a53d711aceefe0336c0c6db1b89dc8257f2c275371edc456fc3f. Indexed integer memory, sign/zero-extended operands, unary bit operations, long/high multiplication, conditional comparisons and NOP. 3,010 compilable machine models, 6,020 generated fixtures; 2,906 both-case independent ARM64 oracle successes, 5 one-case and 99 no-case. 253 new model addresses, no removals.
- Commit d297a4158b3407fd475d30985cff452e1e5b6de4; run 48292196518; artifact 16277252313; downloaded ZIP SHA-256 d61e211b4b9f73797737167e6376d7116d90ba3ebe79870806fe6de395bca9ab. Full integer register state, separate SP/ZR interpretation, immediate pre/post-index and pair writeback, SP-based addressing and frame-pointer use. Reject unpredictable base/transfer-register overlap for writeback. All 17,436 generated C++ fixtures passed; independent native emulator report: 17,126 passing cases, 8,558 addresses passing both cases, 10 passing one case and 150 passing neither (310 inaccessible-address cases). 8,718 machine-effect addresses, 5,708 additions over the indexed-memory pass and 5,961 additions over the preceding 2,757-model checkpoint, no removals. Semantic regression runs 48291567872 and 48292196807 passed.
- Exact manifest union checked locally against previous catalog artifact 16275179037: 528 named semantic addresses unchanged, 299 overlaps, 8,947 unique modeled dynamic starts / 48,120 (18.59%). Machine-effect coverage 18.12%, both-case independently checked machine-effect coverage 17.78%, named semantic coverage 1.10%. There are 39,173 dynamic starts without either model and 47,592 without named semantic source. Pseudocode availability unchanged (57,571/57,572 native text entries). No increase in named semantics, ABI integration or whole-app runtime verification claimed. Emulator cases check the Python machine-effect model on finite successful-memory inputs; generated C++ fixtures test the separate emitter on deterministic model-derived inputs. Direct native-derived C++ fixture verification is a distinct next gate.
- Catalog repinned to the full-register leaf artifact. New exact short unsupported instruction-word histogram ranks remaining small bodies by affected entries and sole distinct unsupported-word blockers; it is triage, not a proof a decoder addition alone will make a body eligible. Full-binary Ghidra was not repeated. The original source artifacts remain separate. Catalog rebuild pending.
