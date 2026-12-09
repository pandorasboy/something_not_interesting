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
| Full Ghidra analysis and pseudocode export | Recovery export: 90,869/90,871 records; 2 failures. See run 48139443393 below. |
| Ghidra exporter | Smoke test and full first-pass export succeeded on GitHub Actions. |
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

## Previous manual resume task

Continue with WorldRenderer::AdvanceSong (0xd699e4, 9348 bytes); divide its control flow into staff traversal, tile classification, note dispatch and state mutation, verifying rather than assuming these stages. Then lift AudioManagerAndroid::Preload (0x9ee918, 3764 bytes) and Play (0x9ef7cc, 4332 bytes). Cross-check field names against existing headers. The exact binary is still required; its hash was reverified in batch 002. Ghidra is unavailable and an attempted GitHub download failed DNS resolution. No automated export was performed. Update this checkpoint after each batch.

## Historical runner setup

Added a GitHub Actions workflow for headless Ghidra 12.1.4, a genuine AArch64 fixture smoke test, SHA-256-gated input download, per-function export checkpoints, exact coverage accounting and compressed artifacts. This supersedes manual tiny batches as the primary approach. The workflow requires the repository Actions secret GT403_BINARY_URL to provide a runner-accessible authorized copy of the exact ELF. The public repository does not contain the original library, and the local chat upload is not directly transferable to the hosted runner through the available GitHub connector. Full export is therefore blocked until the secret is configured. No full-binary results or smoke-test success are claimed until the GitHub run is inspected. See README for invocation, output visibility and retention.

## Full first-pass checkpoint — run 48128970485

- [Run](https://github.com/pandorasboy/something_not_interesting/actions/runs/48128970485) / [artifact](https://github.com/pandorasboy/something_not_interesting/actions/runs/48128970485/artifacts/16199244962).
- Artifact ID 16199244962; zip 20,863,700 bytes, verified SHA-256 62de30313a39c86ed986bdc8d461d470ee139bd4ea916b9e021a898c4b3796b0. Expiration 2027-01-07 18:55:20 UTC; save a durable local copy.
- Ghidra 12.1.4, image base 0x100000. ELF addresses in manual notes = Ghidra addresses minus 0x100000.
- Original raw coverage: 90,871 planned, 90,847 returned pseudocode, 24 failed, 0 not attempted, 0 unexpected. Final assertion alone caused job failure; installation, hash check, smoke test, analysis, export and upload succeeded.
- The archive was downloaded and inspected. .text: 57,548 exported, 24 failed (57,572 planned); .plt: 32,914 exported linkage entries; outside executable sections: 385 synthetic external placeholders returning halt_baddata. Do not count those placeholders as real native implementations. All 48,120 distinct defined dynamic symbol addresses are present; 48,098 returned pseudocode, 22 failed. The other two failures are unnamed. Many pseudocode records carry warnings; export does not establish semantic correctness.
- AdvanceSong (Ghidra 00e699e4), Preload (00aee918), Play (00aef7cc) all have actual first-pass pseudocode in archive. Next semantic task: inspect audio and renderer outputs against existing manual notes and headers.
- [First-pass failure inventory](first-pass-failures.md) records all 24 entries.
- Retry pipeline restores this exact baseline from Actions, checks counts and identity, requires matching analyzed address set, skips all existing successful records, and tries longer fresh decompiler sessions and alternate read-only propagation settings. A retry is not yet verified. Original first-pass errors retained separately. The generated section index reports real executable-section coverage without hiding linkage/synthetic entries. No automatic rewrite of the QoL build or runtime equivalence claim.

## Recovery workflow infrastructure correction

Run [48138919215](https://github.com/pandorasboy/something_not_interesting/actions/runs/48138919215) installed Ghidra, passed the AArch64 fixture smoke test, verified the exact ELF and downloaded the first-pass artifact with matching digest. It failed before retry analysis because download-artifact placed the tarball inside gt403-baseline/gt403-decomp-48128970485-1/ rather than directly in gt403-baseline/. Subsequent index, upload and coverage errors were cascading infrastructure errors, not new decompilation failures. The original artifact is unchanged. The next run requests merged extraction and independently discovers exactly one matching archive, validates the original checkpoint before allowing analysis or publication, and packages the preserved checkpoint even if indexing fails. Recovery success remains unverified until the next run completes.

## Recovery milestone — 48139443393

- [Run](https://github.com/pandorasboy/something_not_interesting/actions/runs/48139443393) / [artifact](https://github.com/pandorasboy/something_not_interesting/actions/runs/48139443393/artifacts/16205993039).
- Artifact ID 16205993039; size 22,815,431 bytes; locally verified SHA256 59e9c764b9e5dbc3545d85dc528c65aea0689214611d95ca17e7fc642c1813bc; expiration 2027-01-07 19:35:56 UTC.
- 22 additional successful records, 90,847 skipped from baseline; 90,869/90,871 exported. Native text 57,570/57,572 exported (99.9965%); 48,119/48,120 defined symbol starts exported. 385 synthetic external placeholders remain excluded from native coverage.
- Final assertion alone failed; artifact, index and all prior successful records were retained. Archive downloaded, checksum, manifest and final failure records inspected.
- Two outstanding entries: Particle::Render Ghidra 00c9d044 / ELF b9d044, Ghidra body 908 bytes but ELF dynamic symbol size 53,396 bytes (end exclusive baa0d8). The actual disassembly has a jump table at ELF 17f4f00, selector this+8 minus one, range 0..393, and many branches outside the analyzed body. The full symbol boundary needs independent semantic review even if the entry can be decompiled. Last errors: response buffer size exceeded, overriding symbol with different type size.
- FUN_01831e18 / ELF 1731e18, Ghidra body 6064 bytes; varnode hash error in both previous variants. Assembly compares PNG chunk IDs IHDR (49484452), PLTE (504c5445), tRNS (74524e53); likely PNG parser, exact upstream identity not established. Disassembly window is not a proven contiguous function boundary.
- Next targeted pass restores artifact 16205993039, verifies the address set, exports both functions' exact Ghidra body ranges, raw p-code and assembly, and attempts C-only large-buffer and conservative settings, then normalized high-p-code diagnostics if still unresolved. Normalized IR is not promoted as C. Previous failure evidence preserved. No Ghidra coverage increase is claimed until the run is inspected. Function-entry coverage is not byte coverage or source equivalence.

## Pass 3 infrastructure correction and boundary audit

Run 48146119378 restored checkpoint 16205993039 successfully, then exited 127 on missing unversioned llvm-objdump before FinalRecovery.java was invoked. Neither of the two functions was retried. Packaging/indexing succeeded; redundant artifact 16206414338 contains unchanged 90,869 successes and 2 failures. The strict final gate failed as intended. Original verified recovery archive remains the baseline. Fix: run the actual Ghidra recovery first, make independent assembly diagnostics a nonblocking separate step, detect versioned LLVM or ARM64 GNU objdump, and install cross-binutils only if needed. Ghidra 12.1.4's DecompileOptions source confirms all five option setters used by FinalRecovery.java exist. The new Java path itself remains untested on a real runner.

Independent local audit of the actual recovered archive 16205993039: among 48,120 distinct defined symbol starts, 38,429 Ghidra body sizes equal the maximum ELF alias size, 9,684 are smaller, and 7 larger; 210 are less than half the ELF size. Examples: ParticleEmitter::EmitParticle (ELF f1f898) 614,364 bytes vs Ghidra 1,124; BattlePetDefList constructor (eb3344) 287,468 vs 179,952; AvatarRenderData::OnPunchStart (e08f98) 96,004 vs 11,792; Particle::Render (b9d044) 53,396 vs 908. These discrepancies are review candidates, not proven missing bytes: padding, aliases, disjoint bodies and split functions may account for them. New targeted pass exports the exact ranges of every analyzed function before trying the two unresolved functions. boundary_audit.py measures interval-union coverage in .text and per-symbol ranges, with a separate body-size comparison. It deliberately makes no claim of semantic correctness. Continue semantic reconstruction with boundary audit prioritized after raw export. No runtime validation, final recovery or measured union coverage claimed yet.

## Full symbol-entry export milestone — run 48149707373

[Run](https://github.com/pandorasboy/something_not_interesting/actions/runs/48149707373) / [artifact](https://github.com/pandorasboy/something_not_interesting/actions/runs/48149707373/artifacts/16210444111), ID 16210444111, 24,316,526 bytes, SHA256 090e90e27579adcfc8209c6377a8712c5928e2ef6600e6eee83ea95583aa06a5 independently verified in the downloaded archive, expires 2027-01-07 20:22:59 UTC. All 48,120 defined dynamic symbol starts exported; 90,870/90,871 raw records, 57,571/57,572 .text records; 385 synthetic bad-data placeholders excluded. Particle::Render recovered by C-only large-buffer mode, 274,175-byte JSON record, but function body metadata remains 908 bytes and C has unreachable-block warnings. FUN_01831e18 (ELF 1731e18) remains a varnode-hash failure; raw instruction p-code (380,979 bytes) and normalized high p-code (479,033 bytes) are preserved, not marked C. The final assertion alone failed.

Exact .text interval union: 11,911,532 / 14,918,808 bytes = 79.8424%; 3,007,276 unassigned bytes in 11,252 gaps. Independently matched the original ELF SHA256 and readelf -wf: 55,636 distinct .text FDE ranges, all FDE starts discovered; their union covers 14,068,708 bytes. 2,939,956 unassigned bytes fall within original compiler FDE ranges (97.76% of unassigned bytes). Only 57,348 gap bytes in 37 intervals consist entirely of zero/NOP words; this is a conservative padding indicator, not an exhaustive padding classification. Direct assembly checks show a large missing jump-table switch in ParticleEmitter::EmitParticle and Particle::Render, plus exception cleanup/landing-pad regions (BattlePetDefList constructor and AddPlatformNameURL). Exact relative tables verified from file offsets (first LOAD VA=file offset): Particle::Render table 17f4f00, branch b9d130, 394 selectors, 296 distinct aligned in-range targets, 295 unassigned; EmitParticle table 180bbb8, branch f22cf4, 1395 selectors, 1243 distinct aligned in-range targets, 1242 unassigned. Original unwind bounds b9d044..baa0d8 and f1f898..fb5874 agree with symbol size. These are concrete control-flow omissions, not just an entry-count issue.

## Next milestone: unwind-backed reconstruction

Workflow restores artifact 16210444111; generates complete FDE and gap inventories and the verified target tables. RecoverRanges.java ranks every incomplete FDE by unassigned byte count, rejects conflicts with other functions or existing bodies outside the unwind interval, disables incremental analysis while decoding, assigns only decoded instructions, adds independently verified switch references, and exports candidate C and range evidence separately from the original immutable function exports. Attempts have a time budget and record outcomes; candidates may contain false linear-decoding assumptions, do not imply semantic correctness, and are not promoted automatically. Last unnamed C failure remains explicit and normalized IR is retained. The job no longer deliberately fails solely on that known unresolved baseline entry; it must preserve the baseline and produce candidate attempt evidence, and raw coverage.complete remains false. This is a distinct research milestone, not a claim of complete decompilation. New Java execution not yet verified. Keep original run artifacts and future candidate outputs; review exact jump table control flow, exceptions, and inferred types before integrating any C.

## Full unwind-backed candidate milestone — run 48154135393

[Successful run](https://github.com/pandorasboy/something_not_interesting/actions/runs/48154135393), [artifact 16220482986](https://github.com/pandorasboy/something_not_interesting/actions/runs/48154135393/artifacts/16220482986), size 35,538,420 bytes, SHA256 001299d89b30b11918123799c95348ac42bccfa9d3062617aef663ea0c6b66fd verified locally; expiry 2027-01-07 21:33:35 UTC. All 11,004 incomplete FDE candidates attempted: 10,986 C exports, 11 C failures, 7 rejected (old body extends outside FDE). Baseline unchanged: 90,870 successes and one C failure. Exact interval-union comparison of baseline with candidate ranges: original 11,911,532 / 14,918,808; with successful C candidate ranges 14,567,196 (97.6432%); with all decoded candidate ranges including C failures 14,848,464 (99.5285%). These are hypothetical assigned-instruction ranges, not semantic coverage. Remaining 70,344 bytes outside all decoded candidate ranges. No promotion.

Compared all 10,986 actual candidate C strings with corresponding baseline: 10,225 identical (2,545,936 added assigned bytes); 761 changed (109,728 added assigned bytes); 5,900 have warnings. Thus body expansion alone does not establish recovered control flow. ParticleEmitter::EmitParticle had exactly identical 9,577-character C despite expanding 1,124 to 614,364 bytes: baseline explicitly warns "Could not recover jumptable at 0x01022cf4. Too many branches" and converts jump to an indirect call. Ghidra 12.1.4 source verifies default max jump table size 1,024; actual table has 1,395 selector entries. Merely adding computed references did not solve it. Official SwitchOverride.java explicitly calls JumpTable.writeOverride; use it for the two verified tables and raise max entries to 8192. Preserve exact original selector mapping separately; override does not validate selector labels or case semantics. Baseline audit found 699 functions with indirect-jump/jumptable warnings (708 "too many branches", 708 "treating indirect jump as call", one normalization warning); opcode inspection found 355 ldr+br, 333 other br, 13 mov+br, seven add+br among the 708 located warnings. Some are legitimate indirect tail calls, not switches; do not override based on warning alone. 

Expanded C failures: BattlePetDefList ctor 00fb3344, AvatarRenderData::OnPunchStart 00f08f98, Particle::Render 00c9d044, GenericDialogMenuAddScrollContent 00d4c09c, AvatarRenderObjectCache ctor 010d12b8, WorldRenderer::DrawTile 00e70778, AnzuManager::GetChannelWithID 011c8eac, DPadComponent::ProcessLastJoystickReading 00c19cb0, OuroborosCharmRenderObject::RenderAura 01250304, AvatarRenderData::AddClothingParticles 00ef7750, Background_DigitalRain::Update 011b50c4. Seven conflicting FDE bodies: 00c903a8, 00c72f98, 00acbf5c, 00ab6f34, 00ab4f68, 00b23f7c, 0131dfec. Exact error strings and body sizes in artifact range-recovery/attempts.tsv. The original unnamed varnode hash failure 01831e18 is still explicit.

Next workflow restores 16220482986, audits exact candidate content and builds a deduplicated control-flow queue of all warned entries, expanded failures, both known tables and last original failure. RecoverControlFlow.java tries fresh larger-limit decompilation (explicit official override only for verified targets), expanded FDE instruction ranges if conflict-free, and separate high-pcode inspection of the two known switches. It reports exact verified target-set agreement, not only C success; a target set does not establish correct selector labels or full semantic behavior. No baseline replacement. Time-bounded and records all attempted outcomes. Seven conflicting ranges remain for separate review. New script and run not yet verified.

## Runner loss and sharded control-flow recovery

Run 48220010220 / job 148017571225 failed because GitHub lost communication with the hosted runner. Actual logs (195,161 lines) confirm all input/setup checks and candidate audit succeeded, including 711 deduplicated control-flow targets, 14,567,196 candidate assigned bytes and 14,848,464 including failures. Full ELF auto-analysis started at 2026-12-09 03:20:47 UTC; final available log entries at 03:21:10 UTC contain numerous GCC exception/LSDA landing-pad warnings. There is no "Analysis succeeded" for the real ELF or invocation of RecoverControlFlow.java, no uploaded artifact, and no direct evidence of the exact host failure cause. Memory pressure and log volume are plausible, not proven. Last verified durable checkpoint remains 16220482986 (run 48154135393).

Replaced the monolithic control-flow workflow with independent jobs: lightweight audited target plan; two individual verified-switch shards, one difficult-function shard, four round-robin ordinary shards; final merge even if one worker fails. All 711 plan addresses are partitioned exactly once. Workers independently hash-check the authorized ELF and use the pinned Ghidra version, no binary or Ghidra database uploaded. Limit two concurrent runners, each Ghidra JVM heap 4G, -max-cpu 2, ActiveProcessorCount=2, nice 10. Verified GHIDRA_HEADLESS_MAXMEM and GHIDRA_HEADLESS_JAVA_OPTIONS from pinned upstream analyzeHeadless script and -max-cpu from AnalyzeHeadless.java. Child-only process group guard writes raw logs to disk (no unbounded Actions streaming), emits periodic RAM/log-size status, stops only its child if host available RAM remains below 1.5 GiB for three polls, free disk <2 GiB or wall-clock exceeds budget. Per-shard Java deadline 100 minutes, 145 minute subprocess guard, 175 minute job. Lower normal payload/instruction limits and timeouts, retain elevated limits on verified giant switches. Shard logs and outcomes uploaded on ordinary failure; a hard runner loss can still lose that shard's local data. Other shards remain independently durable and can be rerun individually. Plan and summary artifacts track exact address sets, missing shards and unattempted functions; the merge does not treat candidate output as validated source. No baseline promotion, no changes to main. New workflow not yet verified.

## Automation pipeline checkpoint — 2026-12-09

### Bounded control-flow lifting checkpoint

Commit 98e82010aa6bcf8c029f3cc14d274a28510b41ff; leaf run 48287625049, artifact 16275101275 (ZIP SHA-256 9e825cd32b7f5217eacf0cabfd033f8c8e7d16bad2539e97e1d89acf5d93694c, independently checked after download). The exact input hash is unchanged. The lifter now supports internal forward B, CBZ/CBNZ and TBZ/TBNZ, early RET, BFM and EXTR, with a 256-byte exact-extent limit. All 4,922 generated C++ fixtures passed; independent AArch64 emulation verified both ordinary-memory cases for 2,430 of 2,461 models. The other 31 had non-modelable addresses in both cases. There are 235 additional models, 221 additionally verified, no removals, and 29 modeled functions with branches. Existing semantic test run 48287625022 passed. The current 317 named semantic models overlap 18 machine models, leaving 2,760 unique modeled dynamic addresses (5.74%); no new named semantic models, native ABI integration or application runtime equivalence claimed. The catalog is repinned to this validated leaf artifact. The new inventory classification is tested in catalog-only mode against artifact 16274605097; exact ELF scan awaits its workflow result. Original artifacts remain separate.
