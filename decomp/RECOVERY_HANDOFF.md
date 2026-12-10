# GT 4.03 reconstruction handoff

Branch: `decomp-4.03`. Read `decomp/STATUS.md` and the latest successful whole-native catalog before selecting a batch. The authoritative binary SHA-256 is `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`.

## Pseudocode archive

The original Ghidra checkpoint is GitHub Actions run **48154135393**, artifact **16220482986**, name `gt403-decomp-48154135393-1`. The downloaded ZIP SHA-256 is `001299d89b30b11918123799c95348ac42bccfa9d3062617aef663ea0c6b66fd`. The archive contains `gt403-decomp.tar.gz`, including `function-index.tsv`, `functions/`, extent audits and coverage metadata. Ghidra image base is 0x00100000. Its retention expires **2027-01-07 21:33 UTC**; it is not permanent repository content.

With an authenticated GitHub CLI and permission to read Actions artifacts:

```sh
mkdir -p /tmp/gt403-baseline /tmp/gt403-pseudocode
gh run download 48154135393 --repo pandorasboy/something_not_interesting \
  --name gt403-decomp-48154135393-1 --dir /tmp/gt403-baseline
tar -xzf /tmp/gt403-baseline/gt403-decomp.tar.gz -C /tmp/gt403-pseudocode
```

Use a private authorized backup or restore the exact baseline if the artifact expires. Do not commit the original binary or raw pseudocode to public Git history. Do not expose the existing `GT403_BINARY_URL` secret. GitHub Actions retrieves and verifies the authorized ELF separately. Ghidra output is evidence, not recovered compilable C++.

## Current verification

Latest completed catalog at the time of this note: run 64 (workflow run 48535158551, artifact 16401022243), 48,120 defined dynamic starts, 15,392 unique modeled starts. Run 63 bulk plan: run 48535158533, artifact 16399379065. The first local-FP replay examines 147 candidates and uses the existing guarded decoder and compiled runner with synthetic ordinary FP memory. Run 2 (48538150388, artifact 16402986524) passed 144 native/compiled full-state comparisons for 72 new machine-lift roots. Catalog promotion validates original words, decoded operations and disjointness. The first failed run receives no credit. Keep machine and named semantic coverage separate.

Prefer larger batches with shared dependencies and consolidate verified promotions rather than rebuilding the full catalog per overload. Re-read current branch and workflow results before proceeding.

## Bulk closed replay follow-up

Run 48539473218, artifact 16401343763, verified 187 new machine roots and 374 full-state native/compiled cases. The 534-entry closure is not additional coverage. The next candidates are the 381 remaining structurally eligible short closed roots, then instruction-extension and pointer-profile failures. Keep the previous 813 rejection diagnostics; do not re-run them unchanged.

The second bulk partition (run 48540244682, artifact 16402038424) verified another 168 roots and 336 cases. All 1,381 eligible short closed roots from catalog 65 are now considered; 355 accepted and 1,026 rejected. Do not repeat unchanged profiles. Next focus: additional exact instruction forms, larger structurally closed roots, and bounded fixture improvements for specific rejection classes.

## Extended closed replay

Catalog 67 (run 48540649801, artifact 16403815216) confirms 15,819 / 48,120 distinct modeled starts, 15,613 machine lifts, 4,840 semantic models and 30,052 native/compiled machine cases. Extended replay commit 4585d92109e8c445d1f5ff978b26ff39e6746594, run 48542259374, artifact 16403481382 (downloaded SHA-256 3ef16ca2d5db2f1a5e8338d09f931bdcd7ffef300a74197821e85f6a3a71bb7d) passed 544 full-state native/compiled comparisons. 243 of 555 previous memory failures recovered using new pointer profiles; 29 of 78 larger roots recovered, total 272 new machine roots. 361 rejected; 1,319 closure entries do not count as additional roots. Catalog promotion independently validates exact bodies, dependencies, local binding, FP scope, two-seed fixtures and disjoint accepted roots, while allowing only the explicitly pinned 555 prior rejected candidates to overlap. Expected 16,091 / 48,120 distinct modeled starts pending merged catalog success. No named semantic or ABI credit. Next focus: exact unsupported instruction families or typed matrix semantics; do not replay these same 633 candidates unchanged.

## Guarded SIMD extension

Catalog 68 (run 48542858430, artifact 16404711268, independently checked ZIP SHA-256 bd092e90e0a8695c9f437ec13a04d20deae9d604d79fc3551b5077e12702f001) passed and confirms 16,091 modeled dynamic starts, 15,885 machine lifts and 30,596 native/compiled machine cases. Opt-in SIMD extension commit 9010a73c482abe36cb67f9c6f2f05b1c29603b3b, successful run 48546087463, artifact 16405348828, downloaded SHA-256 7987f677d7914611e281d4f2037c83f497352b7cf7861998fa0267a81b969ed6. New guarded compare masks, pairwise additions, and raw scalar lane extraction. 64 synthetic microfixture comparisons (no coverage credit), 12 previously unexamined closed roots, 11 new roots and 22 exact-original native/compiled full-state comparisons. One PetRenderData::GetCenter root rejected. No previous roots or rejection addresses overlap; all 11 accepted roots have no additional dependency-only entries. Named semantic and ABI credit remain zero. Expected 16,102 modeled starts after independent catalog integration. The next priority is either named semantic recovery of the verified vector/rectangle methods or targeted new instruction/dependency support rather than unchanged replay.

## Consolidated integer SIMD, aligned closure and named geometry recovery

Catalog 69 (run 48546476327, artifact 16405998156, SHA-256 6cf64aabcdeb208143f55894380fb8679082cc21fcc6082512d4f4b9576d62eb) passed. Confirmed 16,102 / 48,120 modeled starts, 15,896 machine lifts, 4,840 semantic models, 30,618 machine cases. Integer SIMD run 48547327890 on 9ce4294bc5e5c7151252609989d15eaf79fd70b4, artifact 16406880273 (ZIP SHA-256 d93805c55023ee71f610c1c545c5f62f922f4bef10c9aa242136ad061bbbcaba) passed 168 synthetic decoder cases and 10 exact native/compiled cases for five new roots. Failed initial compile run receives no credit.

Aligned and expanded closure run 48549027900 on a58d2e1092b4f4e48b7ead9af0a5832334c8af57, artifact 16407261679 (ZIP SHA-256 c04f1d2542b646e050ef9bddc31c27bada2fa667e5f22e6a05129b8af2f1a4f7) passed 898 native/compiled full-state and trace cases: 418 of 833 previously rejected roots and 31 of 61 newly structurally eligible roots, 449 total. Exact extent cap 4096 bytes, depth 24, original 2048 dynamic instruction cap; 1271-entry dependency closure is not additional coverage. Synthetic aligned inputs, correlated pointer ranges, small scalar inputs, no actual object-layout or multithreaded atomic guarantee. 445 rejected retain evidence; one earlier FP SIMD failure remains separate.

Named geometry run 48549572076 on 3a793960bede4a5c4fa99fcced611b2a6f048a53, artifact 16406997261 (ZIP SHA-256 ed1780ade7a5a262fc8c3d930d615231e9019d8488f6230c01dfc809df71cc6a) passed 480 original-native/compiled semantic cases for 15 models: four matrix products, six vector dot methods, four rectangle overlap/bounds and one componentwise rectangle add. All overlap machine models (13 already integrated, two in the integer SIMD batch); no extra distinct-root credit. Matrix output disjoint; raw storage ordering, signed zero tie selection, nonfused rounding, cumulative IXC, no ABI claim. Exact pinned evidence and candidate mapping added to catalog.

The consolidated promotion expects 16,556 modeled starts (34.41%), 16,350 machine lifts, 4,855 semantic models, 31,526 native/compiled machine cases. Merged catalog verification pending at commit creation. Prefer shared dependency and exact data provenance recovery rather than rerunning the remaining 446 rejected candidates unchanged.

## Exact global binding and game-dependent closure

Catalog 70 (run 48550247845, artifact 16407547857; ZIP SHA-256 2bedb53b87ab1574161d4ec19c7b884faa3afe8af740b69f732f1b0ef3c8ccf9) succeeded and confirms the consolidated 16,556 modeled starts, 16,350 machine lifts, 4,855 semantic models and 31,526 machine comparisons. Global closure run 48551024272, commit 31b67accced5563aeb581d6dc7da58a8b46a1c5a, artifact 16408370575 (ZIP SHA-256 6fbcd5d1eab1679b3676e472795f832a95c0a027526618413d038589efb9e775) independently passed 144 complete native/compiled comparisons for 72 game-related roots. All 107 candidates are prior rejects, 35 still rejected; no accepted roots overlap. The exact R_AARCH64_GLOB_DAT relocation at 0x1dfd0e8 resolves the defined writable g_pApp symbol at 0x1e16ec0 under explicit local binding. The original three helper bodies establish the observed pointer accesses and offsets. Application and game objects are synthetic fixture regions; all other admitted image reads are exact readonly qwords or locally bound PLT slots. No real runtime global value, app class layout, interposition, ABI, or extra immutable-data model credit is asserted. The catalog independently validates the relocation, symbol, helper bodies, exact ELF words, both initial fixture overlays and traces, and marks conditional_global_binding=g_pApp. Expected 16,628 / 48,120 (34.56%), 16,422 machine lifts, 31,670 machine comparisons, pending merged catalog completion. Across the seven closed bulk partitions, 1,538 distinct candidates, 1,164 accepted, 374 rejected. Do not repeat those rejections unchanged.

### Verified checkpoint — catalog 71

Catalog run 48551644207 (run 71) and semantic regression run 48551644071 (run 222) succeeded on code commit ea6f33ca6b6e2aebffe9764b8b3b126354ae4472. Downloaded artifact 16408536186 independently matches ZIP SHA-256 53263f2734756cd0535c0f220136d2cc57dab6e97afb5676e569c2ccb62b3536 and authorized ELF SHA-256 594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52. Confirmed **16,628 / 48,120 distinct defined starts (34.56%)**, 16,422 machine lifts, 4,855 semantic models (1,433 other named models), 31,670 compiled/native machine comparisons. 72 conditional g_pApp roots are explicitly labeled; excluding local binding the catalog reports 11,107 unique modeled entries (not deduplicated dynamic starts). Remaining 31,492 defined starts unmodeled.

Since catalog 69: 526 new distinct machine roots, 1,052 full machine comparisons, 15 named geometry models overlapping those machine roots or existing ones, 480 separate native/compiled semantic comparisons, 168 synthetic instruction tests (no root credit). 1,538 distinct roots considered across seven bulk closed partitions; 1,164 accepted, 374 still rejected. Of those 374, 244 fail exclusively for non-modelable addresses, 47 alternate address failure and incomplete return, 35 exclusively incomplete return; other failures preserve FP domain and exact global image access diagnostics. Leading shared remaining game-state failure: AvatarRenderData::GetClothingItems(bool), 14 roots at observed PC 0xde5a38; ShoesAreOfType, six roots. Container iterator dependencies and dynamic readonly table reads are additional shared bottlenecks. No repeat of unchanged fixtures; prefer exact provenance and new bounded input contracts. The bulk local FP push filter now tracks its own source and imported leaf/call dependencies instead of every unrelated bulk file.
