# Current reconstruction checkpoint — resume here

**Updated:** 2026-12-11 (catalog 120; catalogs 121/122 consolidation pending). **Active branch:** `decomp-4.03`. **Repository:** `pandorasboy/something_not_interesting`.

This is the compact, current handoff. Read [../AGENTS.md](../AGENTS.md). [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md) is the chronological evidence history. Actual remote commits, completed runs and validated catalog artifacts take precedence over older notes.

## 1. Latest verified state

| Field | Value |
|---|---|
| Verified catalog/code commit | `a75eb2e46a9388dad26b030fcaff2d30ecd8d8e6` |
| Catalog run | [48778371585](https://github.com/pandorasboy/something_not_interesting/actions/runs/48778371585), workflow run #120 |
| Semantic regression | [48778371632](https://github.com/pandorasboy/something_not_interesting/actions/runs/48778371632), passed |
| Catalog artifact | `16520293223`, `gt403-native-catalog` |
| Catalog ZIP SHA-256 | `967dca44cabf5d9144257d1b289d1d693ef623a1c9ca43a4f46268bbf3bc7551` (independently rehashed and CRC checked) |
| Catalog artifact expiry | 2027-01-10 12:15:12 UTC |
| Original ELF SHA-256 | `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52` |
| Pending integration or verification | Catalog 121 run 48783003577 (nine roots) and catalog 122 [48783765300](https://github.com/pandorasboy/something_not_interesting/actions/runs/48783765300) at `79772dca58f7db9a3c455de04552f06156882ee2` (all eleven independently verified roots), both in progress at latest observation. |

| Measure | Verified count |
|---|---:|
| Distinct defined dynamic starts | 48,120 |
| Modeled defined dynamic starts | 23,559 (48.96%) |
| Remaining defined dynamic starts | 24,561 |
| Machine lifts | 17,038 |
| Semantic models | 13,751 |
| Other/non-library named semantic models | 7,672 |
| Compiled native machine-oracle cases | 34,150 |
| Actual immutable-data-backed models | 219 |
| Distinct bulk candidates / accepted / rejected | 1,942 / 1,780 / 162 |
| Unmodeled dependency/type / complex CFG / small extension routes | 22,085 / 1,764 / 712 |

The catalog contains 57,572 native text entries and 23,570 unique modeled entries including entries outside the dynamic-start denominator. Triage routes and semantic hints overlap.

### Catalog 120 and initial nine-root follow-up

Catalogs 119 (48777630922, artifact 16520460954, reported ZIP SHA-256 `d044b1311e6af4d90553588938024684188b24acddf8763db241594c6dc377ad`) and 120 (48778371585) succeeded. Catalog 120 ZIP independently rehashed and CRC checked, summary confirms 23,559 distinct modeled dynamic starts; 61 preceding verified roots now included. Catalog 120 semantic regression 48778371632 passed.

| New independent batch | Code commit | Native run | Regression | Artifact | Roots / comparisons |
|---|---|---:|---:|---:|---:|
| Renderer timer and clothing | b6823ff6953305cd64a443151c35964a4f2775ee | 48781910420 | 48781910385 | 16520847558 | 7 / 224 |
| DronesPunch captured particle callbacks | 1c52db8829c5c12cec3501e3b6c6dbc544b933b2 | 48782619773 | 48782619689 | 16521193174 | 2 / 64 |

Both native runs and regressions passed; zero rejected roots; both ZIPs independently rehashed and CRC checked. Renderer ZIP SHA-256 `163e85b1213ec88afa23251b216847c36cc08795b10b937e0829d22d3bdf682d`; Drones ZIP SHA-256 `10bb1d431502516d21e8bd9595b9b22b3bc115aabdbca6701e6f0b2140f33341`. Exact evidence, fixture and compiled-result hashes pinned in catalog/verify_game_clock_state.py. New roots 0xff5a64, 0x113c624, 0x105f7c4, 0x1114b90, 0x1102d6c, 0x1088a8c, 0x105ffdc; 0x11ebdd8 and 0x11ebf00. The seven renderer models reuse 16518245139, with initialized flags, signed wraparound timers, bounded action/clothing branches, no new particle trigger, no linked avatar in STP and no new pulse in blaster. Drones models reuse 16517756256; exact writable non-relocated .bss table pointer 0x1f1c9b8, synthetic disjoint initialized capture storage and bounded table index 0..7, finite FP, no general std::function ABI or real runtime table value. All nine distinct roots were unmodeled in catalog 120; no machine-lift or dependency-only credit.

Scrollbar receiver inspection at `86a4392c9fbcc08460a1c0e54a00c9c44d2778de`, run 48782417665 / regression 48782417524 succeeded. Artifact 16520492651, ZIP SHA-256 `a8450a3f5f8394dff7f59e5abbae8efd09f37753fd71907e10095b740d35b5d7`, evidence JSON `adb5559c0fd67420deef452d883fb3c1a6a622fa6371e237300c55248a59fb47`, independently rehashed and CRC checked. Contains 20 exact roots, 12 first-level dependencies and four concrete primary bindings; no inspection coverage credit. Prioritize 0xa296a8 and 0xa296e0: ScrollBar::Init stores factory return at +0x168; factory roots 0xa2971c and 0xa29bf8 call component constructors 0xa38378 and 0xaf5828 through defined PLT. Prove factory/constructor vptr association, slot-32 relocation and complete exact receiver read/trace set (BLR at root+0x20), test null receiver untouched output and both concrete component rectangles; no arbitrary virtual dispatch. Continue remaining 22 of the original 77 renderer roots and remaining short instruction extensions, prioritize shared dependencies. Reuse successful artifacts; do not rerun unchanged batches.

Catalog integration commit `ba170aa603a586d6c19b43e2d690d4c9865ed4d9`, catalog 121 run 48783003577 / semantic regression 48783003409 were in progress at last observation. Projected aggregate **23,568 / 48,120 (48.98%)**, 17,038 machine lifts, 13,760 semantic models, 34,150 machine comparisons. Nine new semantic roots / 288 comparisons, independently verified; official aggregate stays catalog 120 until successful new ZIP is independently checked. No unrelated source or QoL changes.

### Exact scrollbar getter reconstruction

The two additional scrollbar roots now passed exact ARM64 and compiled C++ replay at `7bb140bdae62b9cdf8926e36ada4273bfdb4a15d`: native run [48783518102](https://github.com/pandorasboy/something_not_interesting/actions/runs/48783518102), semantic regression 48783517932, artifact 16522391568 (expires 2027-01-10 12:34:06 UTC). ZIP SHA-256 `d65b16c21a14955ffbe6709bf0769190af687d10fc1154d43f9f5bc3a0fe8233`, independently rehashed and CRC checked. Evidence SHA-256 `0569f1fed17328a3f757e741122534998f90a9c0c27c27a2dfeafc464c7f3691`; fixtures `3b8797a8e5dd50a6e3baf3a4c3b4f2032031ed4d1f2b376922e93fa54310c9e6`; compiled verdict `55bbe1e5d97e1d690c02f2091007420b98cc7e413b3b03e7753ea3f28262419e`. Two new semantic roots, 64 comparisons, no rejected roots. The pinned inspection and original ELF establish ScrollBar::Init slot-32 factory return stored at +0x168, base and horizontal factory constructor PLT identities, exact GOT vptr bindings and single-base RTTI chains to EntityComponent, and getter slot-32 targets. Rect offsets are **0x114 for ScrollBarRenderComponent, 0x15c for HorizontalScrollBarComponent**. Native fixtures exercise null receiver (output untouched), both exact concrete receivers, two load biases, finite disjoint rectangle/output storage and exact read/write sets, executed call/return trace and original closure words. Allocation/construction is not executed; no arbitrary virtual target or full runtime ABI claim. Root addresses 0xa296a8 and 0xa296e0; dependency-only bodies receive no coverage.

All three new batches were independently checked against catalog 120 native-functions.tsv: **11 distinct previously unmodeled defined starts, 352 native/compiled comparisons, zero machine-lift credit, zero rejected roots**. Catalog 121 (nine roots) still in progress at latest observation. Latest integration commit `79772dca58f7db9a3c455de04552f06156882ee2` pins scrollbar archive and complete independent native replay in catalog verifier. Catalog 122 run [48783765300](https://github.com/pandorasboy/something_not_interesting/actions/runs/48783765300) / regression 48783765312 in progress at latest observation. Projected aggregate **23,570 / 48,120 (48.98%)**, 17,038 machine lifts, 13,762 semantic models, 34,150 machine cases. Official aggregate remains 23,559 / 48,120 until completed artifact is independently checked. Do not sum catalog 121 and 122 additions: 122 includes all 121 roots.

Next actionable targets: 22 remaining renderer-family roots; ComidaCrusherRenderObject::Update 0x11e6a10 (bounded exact tree at owner+0x160 and selected vector frame store, no linked avatar branch), SeafoamScarfRenderObject::Update 0x114cad8 (exact local vector length, finite selected frames and raw clock at g_pApp+0x1cc), HatRenderObject2::Update 0x10df3bc (clothing lookup and exact virtual mismatch dispatch), StateCape/ShadowCrown/ZombieHorse state helpers. Reuse 16518245139. Short-extension evidence 16517756256 has 19 trap-only roots (18 destructors and bx::debugBreak; not returning functions, no coverage without exact terminal-exception contract), remaining code literal and FP cases (0x1406b54 unsigned conversion, 0x176d950 polynomial log with fused lanes and immutable coefficients, 0x17dfc6c explicit FPSR exception effects); prioritize reusable precise instruction decoding and code literal data provenance, not generic runtime stubs. Other complex dependencies include particle allocation/emission, exact renderer virtual-tail dispatch, live typed maps, and container ownership. No new machine lifts claimed this session.

### Historical additions after catalog 118 (integrated in catalog 120)

Catalog 118 [48769731614](https://github.com/pandorasboy/something_not_interesting/actions/runs/48769731614) and regression 48769731605 succeeded at `e7c64bfabe9a5b4b5e0f1a5240a66b052817d578`. Artifact 16515872869 (ZIP SHA-256 `f46ccec37b5458bcef4280d93c9e819d330ac0862173ce4c2b724c054e0a1dee`) independently rehashed and CRC checked. It includes the three preceding guarded renderer-child roots. Current session adds 61 distinct previously unmodeled defined dynamic starts: 59 semantic roots / 1,888 native/compiled cases and two machine roots / 14 full-state cases. All six successful native ZIPs independently rehashed and CRC checked; the 61 addresses are disjoint and none have a machine or semantic model in catalog 118. Dependency-only bodies receive no credit.

| Successful batch | Code commit | Native run | Regression | Artifact | New roots / comparisons |
|---|---|---:|---:|---:|---:|
| Initialized renderer family | c86acc97d51a70ee55cb5e580cd662bfe00b7f25 | 48774906330 | 48774906324 | 16518450702 | 24 / 768 |
| Short geometry | 1825ce4b0e90fef385473ef31c60bfa4c22ea7d4 | 48775315706 | 48775315698 | 16517713947 | 8 / 256 |
| Short geometry retry | 2e19a9f64acd00a182aee51b754725c488d1d0ce | 48775675442 | 48775675317 | 16517928895 | 3 / 96 |
| Concrete primary target sets | eaf23711b6c9a80a3c0198aee054ab702831a249 | 48776826645 | 48776826617 | 16518507478 | 2 machine / 14 |
| Preallocated renderer vectors | 67f8f441a8f5ee5077cc751ce896dbd2a1ee013e | 48777167148 | 48777166993 | 16519921404 | 17 / 544 |
| Renderer action and timer | e537d2a5ba8bf320e396e20e22d0f2967aead438 | 48778124344 | 48778124282 | 16519108516 | 7 / 224 |

All listed regressions passed. Verified ZIP SHA-256 pins in the same order: `0de9cf80fa151752c47b92d9ef65413483f08c38944e9da1529d98384b20f1c9`, `81d851f8a509b61224a584199eb9e9265cac8c9a850a62cd8b17316d530eea65`, `da4b220a35001808fe6446a719ab95a84bd8dd2e72d2f07dabeb645f76746b5f`, `c69b04e4b849805f4c4802e1c702e32f5bde3ae502dcf5f14d8b58a46861dafd`, `3a0ef71d262f407fe15b5843e606af3050f317222f8d497413dc063fc2e9cccd`, `39c7adeefcacf342a8a7397f18a1b2cfbd92c8ceb4cb34b00077ae0d384ae34c`. Component evidence, fixture, manifest and compiled-result SHA pins in `catalog/verify_game_clock_state.py` and `catalog/verify_concrete_targets.py`; all six archives in catalog workflow. Preserve first renderer-family failed compile 48774706659 (missing stdexcept; native 768 passed), original geometry three rejections and corrected retry (combine adjacent screen scalar guard region; local variable no longer shadows raw instruction bytes), concrete runs 48776165085 and 48776630316 (wrong PLT slot then RTTI relocation helper excludes jump slots; corrected exact 0x1db9420 R_AARCH64_JUMP_SLOT and full read set). No remaining rejects within these six selected batches.

Inspection 48773823365 / artifact 16517756256 ZIP `063f8ef7642882fe57c2cbde8dae62cf1a30befa979911a1c6033830b729d403` contains 64 original bodies and 12 local dependencies, 35 short-instruction candidates, eight primary tables. Inspection 48774002680 / artifact 16518245139 ZIP `0bd64d32527c35726eaae48d2feb5a8165e5355987eb447f6b0f7099a8a6eeba` contains 77 unmodeled short callers and 35 local dependencies for exact GenericAvatarRenderObject::Update closure; 48 roots now independently modeled, 29 remain, no inspection-only credit. Both inspection ZIPs independently rehashed/CRC checked. The 24 initial renderer roots use initialized base flags 0/1/32/33; 17 vector-selection roots use valid disjoint preallocated 24-element storage, exact synthetic writable source descriptors and finite FP; seven action/timer roots use bounded action state, local clock, immutable thresholds, writable pointer identity only, musical instrument pre-trigger idle elapsed <=5000 (new dance tail excluded). Short geometry: four Mat3/Mat4 upper-left add/sub, screen mapping, list lookup, fire spot, strided transpose, RGBA8 conversion, message parameter; exact bounded storage/finite FP, no general runtime ABI. Machine roots 0x1118d14 and 0x1499e98: exact five concrete Tonfa configuration case/vptr assignments and inherited/overridden timestamp pair; RTTI, relocation, target words, generated allowed-target dispatch and full trace/register/read/write replay. No allocator/constructor execution, no arbitrary virtual targets or additional semantic credit.

Consolidation at `37f8e3096708ac99fe35f19c8f92685feb2791fb`: catalog 119 [48777630922](https://github.com/pandorasboy/something_not_interesting/actions/runs/48777630922), 54 roots pending aggregate (52 semantic +2 machine). Latest consolidation `a75eb2e46a9388dad26b030fcaff2d30ecd8d8e6`: catalog 120 [48778371585](https://github.com/pandorasboy/something_not_interesting/actions/runs/48778371585) / regression 48778371632; includes seven additional action roots. At submission, catalog 119 was building and catalog 120 downloading pinned inputs. Projected catalog 120 23,559/48,120 (48.96%), 17,038 machine, 13,751 semantic, 34,150 compiled machine cases. Do not promote the projected totals until successful aggregate ZIP is independently checked. 

The following older checkpoints are historical and superseded where applicable.

### Latest exact game-method evidence and reconstruction

Inspection run [48738497619](https://github.com/pandorasboy/something_not_interesting/actions/runs/48738497619) succeeded on `4cb031bdb7e55ebb8340993fb6107e2926747eba`. Artifact 16497258404 ZIP SHA-256 `31dd76f3b34f7912a0eadda97cc651a5b1f028d5e24d4ede63516b09fb18ff1a`; 29 roots, 16 first-level local dependencies, no inspection coverage. Archive SHA and CRC independently checked.

Native game-state run [48740527942](https://github.com/pandorasboy/something_not_interesting/actions/runs/48740527942) and regression [48740527755](https://github.com/pandorasboy/something_not_interesting/actions/runs/48740527755) succeeded on `a6951a7e31cb10f0e2b9b3347b6d3cd2261b59df`. Artifact 16499210429 SHA-256 `0d5d509ad92c9e3fdc36cbbbb1c1df91831ca834b3cb0f1022e0a893b0673fcd`, evidence `03fb19b112c86f936851fe089307184eac60bbd1e804ce8296959b07c668e27d`, fixtures `7ce7be241de13cee1fa4d557dae484ca45d5f706d34843f44f4476fd301ce9f7`. ZIP independently rehashed and CRC checked. Eight new semantic-only starts, all 32 cases each, no rejection. Conditional initialized g_pApp and exact defined local PLT bindings; no allocation or arbitrary process state. Distance uses original vector length closure with explicit TLS guard. No machine credit. Integrated in catalog 110.

### Shared clock-state reconstruction

Inspection [48741171201](https://github.com/pandorasboy/something_not_interesting/actions/runs/48741171201) passed on `ca5ae0440f6ac312567337d0dddf84745abaebbb`: artifact 16498669451, ZIP SHA-256 `90ad89468aa4c0611d7e00500057c5caa2663c2508fcc7f337c6e4059c3ae77c`; 31 roots and seven first-level dependencies. Native run [48741768121](https://github.com/pandorasboy/something_not_interesting/actions/runs/48741768121) and regression [48741767943](https://github.com/pandorasboy/something_not_interesting/actions/runs/48741767943) passed on `3f419a93489ef8fd374ca8b092dc7c4f31ba684e`. Artifact 16499835362 SHA-256 `0d7c6d8ce5528cb3cab2463f528417d847726996c67c16b194a10c713b8d2909`; evidence `05c85140f52f56a0a2d167f428f4e127cd2821cbe064ea650e24f254e5ad236d`, fixtures `f96e99364fb1537a7ae4ff6b8c02206cb9bcfb3377556cd20bc26555d8b4325a`. Both ZIPs independently rehashed and CRC checked. 24 roots, 768 native/compiled comparisons, zero rejections. Seven inspected roots deferred, not credited. Conditional exact local calls and initialized singleton; two FancyFlute models use actual immutable binary32 1000. Both native artifacts pinned and integrated in catalog 110.

### Consolidation and next targeted recovery

Catalog 110 succeeded on d84973b6186a70a006cc5df03d5eb0159b0fac15. Artifact 16500551893 SHA-256 ed21acee7b09f79fac6179a76ba85496d1361f36836166068ab8da464aeac84d independently rehashed; CRC passed. 32 game/clock roots and 1,024 cases integrated. Do not rerun successful native workflows just to refresh their evidence. The new clock_extension.py batch adds optional FP argument initialization, D8-D15 lower-lane preservation, and exact per-site virtual target checks without changing the historical default replay path. Native run 48751022941 and host regression 48751022460 succeeded on 5376f8f214b12085f68af53452c3ae81f7869bd5. Artifact 16503417332 SHA-256 3eac2e466454c802651ba00b4f96bd0384ebfbfda39915d7f07e79f39e12c7e5 (independent SHA and CRC verified); evidence ae09549d58b38a433357f008668b41d5603507be45b27d62797b83a332d6df6b, fixtures ec089aeb4c80eec8f2c9ea10eb2b304e0cc261d526f2391c1ae9f4aec14dcc15, compiled-result 4b6b71cb5e4ef6f983fe0a778dbb3724c40ba8d822b5ed4b1c516e8b6b8065cb. Three roots 0xb87268, 0x1089b30, 0x1089bc4 and all eleven exact primary vtable duration slots passed, 96 comparisons, no rejects; integrated in catalog 111.

Previously four clock-state roots deferred; AllYouCanEatBib and RadiantDoomStaff now independently verified; remaining two: `0xa30690` ProfileManagerComponent::OnUpdate (FormatFrameResults tail), `0x11de0c8` OtherWingedAngelRenderObject::Update (UpdateSpriteOnStates). Reuse 16498669451 and follow-up inspection run 48752290498 on 8c8605e679d0c0f046571850ad43a35a82dbcd8a (24 new short roots and four local dependencies). Larger conditional dependencies require exact closure/branch proofs.

Memory-selector switch native run [48751834561](https://github.com/pandorasboy/something_not_interesting/actions/runs/48751834561) passed on `6f8f94f8d4ac67b4932e068b0e9d7c03c045d9c6`. Regression 48751834386 passed. Artifact 16504390524 SHA-256 `cb0a97fa7bf71f737178a595d7d03ada7422284755786524d34fb280ff11badc`, independently rehashed and CRC checked. One new machine root `0xd5fadc` GetPickupBoxFrameFromItemInfo, 29 in-range selectors + one out-of-range case at two image/object biases, 60 compiled/native comparisons. Exact incoming x0+4 selector, unsigned bound, immutable table and target/default CFG. Other 380 candidates structurally rejected; no credit. Prior syntax failure 48751766308 superseded. Fixture hash `4d3a68e245af26f27bdf216e3a93ec46bee8777e9bb9a0f912b45fc4a531348c`. Catalog gate pins the artifact, re-decodes the original words and validates all initial selector overlays and full read/trace evidence. Clock gate independently replays all 96 cases and all eleven relocation-bound vtables. Verified in catalog 111: 17,030 machine lifts, 13,648 named semantics, 23,448 unique defined dynamic starts. No double-counting of dependency roots.

Follow-up inspection run 48752290498 succeeded, artifact 16503394657 ZIP SHA-256 `0e55b577dab65531d21075214ef2cf5de6fcdedee70f3a54cc62b74296c2b086`, independently rehashed and CRC checked. 24 fresh roots and 20 first-level/local dependency bodies, inspection only. Ten new clock-family candidates: four leg reset/respawn methods, preallocated AnimatedHood reset, four MasterMagic punch-end implementations (including two distinct secondary-this thunks), and TimeGetAsSecondsSinceMidnight. Native run [48753357344](https://github.com/pandorasboy/something_not_interesting/actions/runs/48753357344), regression 48753357168, both passed. All 10 roots, 320 native/compiled comparisons, no rejects. Artifact 16504523548 SHA-256 `78c57da502be98fd7d36660a28c2a47daedf3296173b20d846ba40d2c489b66c`, independently rehashed and CRC checked. Evidence `81bd427799df9703f41bbcbda2afc787d79a68d85bd2c5d37f6c9e9db46a40f0`, fixtures `f929d8e7efffef0420454571c38095d7fe807c40ccdf0f3a44c9959e6e33042d`, compiled result `4cb7388255ecf97618b861d3896e21cbf996d820df73450318af518abb9cd96d`. Consolidation gate pins/replays all 320 cases. Bounded valid disjoint vectors, empty path, preallocated hood child only, full canaries and exact clock closure. Integrated in catalog 113.

Renderer-state batch implemented using catalog 111 and both pinned inspection archives. Eight candidates: initialized GenericAvatarRenderObject::Update, CoveredCape, PineapplePizzaPaddle, SuperSantasSack, Mageblade, cached AllYouCanEatBib GetState/Update, fresh PVE NPC Update. Exact bounded flags 0/1/32/33, synthetic initialized non-null marker, no allocation or virtual initialization, one-node cached bib map, fresh PVE state only. All eight roots verified, 256 native/compiled comparisons, no rejections. Run 48756211083, regression 48756211061 succeeded on df2e2c2565ed64e58f463a565256dc81ef9fa2dc. Artifact 16506511493 SHA-256 `79c23d7705de5bed12ac77a202d70b8ee22c1bf2af97b0dc69a860dd917eeb4a`, independent SHA/CRC checked. Evidence `0145e3608b291bebdc96837343291934ec2e7aa7c21979b96fe03e3459be1f9d`, fixtures `85271aeb542f209748f2252e9956743967853d287c1df3aa7e5192e861e48218`, compiled verdict `09fe8508718fdf29c56236a136702c58c65a48814dcfcbb4026bff84a4dc2503`. Integration pending. Corrected catalog 113 run 48755815901 and regression 48755815818 passed.

New indirect_call_evidence.py inspects exactly 205 single-indirect-call candidates with original extents, one BLR site, prior primary and relocation decoder diagnostics, exact primary table and RTTI evidence, bounded closed typed-argument target bodies. Inspection succeeded in run 48756715526; artifact 16507581458 SHA-256 `3af635001c00d7e86401afe0b0a605b796218430dae974b52b8986aeaba7a74e` independently rehashed/CRC checked. 205 roots, 37 primary tables, 29 closed typed target bodies. Prior primary proof rejected 176 no exact owner, 27 unproved indirect register, two unreachable instructions. New nested_primary.py implements three exact JSON accessors with concrete relocation-bound receiver tables and single-base RTTI chains; native run 48757392441 passed on 45e67a2c7d4a72af0342d5fbe563663cd75d3db6, initial run 48757331626 failed from stale catalog 110 pin (corrected). Artifact 16508086952 SHA-256 `3a8a27f0a2f8b347c22330139c087f197429c17fc07d8b50ea4057ed9074e8fb`, independently rehashed/CRC checked. Three roots 0xf13e98, 0xf13eb8, 0xf13ed8; six full-state/trace/read-set comparisons. Fixture `d130f25b86d1cb10c01609ba26470cff5a0cc5f2986dbdbc13835f0bf440edea`, evidence `d467ff3091dbf52f653fd1089a2382b1684cceaacb9c0dc030ae0248cf72afe9`, compiled verdict `4f09f474205ed22047f3d41fdec06c3263cda0f2a427e637a1fb9b709e5a14c3`. Pending aggregate integration. No inspection credit. Five additional renderer candidates implemented: RadiantDoomStaff CheckPositionReset and initialized Update (exact inline clothing accessor and bounded clock thresholds), Sombrero GetFrame and FishTank Update (explicit synthetic initialized writable vector descriptors at instruction-derived addresses), Gatotkaca Update restricted to action 4. Run 48757658058 and regression 48757657909 passed on a53d3d7361fad0ce40aee83cbd65e48483ce678d. All five roots, 160 native/compiled comparisons, zero rejects. Artifact 16507042548 SHA-256 `14f9df95572db5d27d1e6a4cdd70f580751aff4d3a8693bb855d8c2026a124f4`, independently rehashed/CRC checked. Evidence `3ba609d8aab822948306f1f7c3398c8db17a4098f5e881a366234f2b8850492b`, fixtures `2b57cd9240a4df364d45db8c7c8cc0f72da634c1d6d78b5c0e5606a7effc9a9d`, compiled verdict `706908d25f66b6a31634e5878f51efd76ee813d61d0275491c4b95671af55136`. Pending aggregate integration.

### Game method dependency recovery and bounded mutations/storage

Catalog 114 failed at final TSV export, KeyError bulk_fixture_profile. Corrected only nested receiver classification in cd7c5ebc42e4bcd1896d1f3af02e97c49fa99a8f; catalog 115 run 48761440792 and regression 48761440791 passed. Prior proof and artifact hashes unchanged.

New dependency inspection run 48761658408 passed on 03ec232d84fbb9e34c3e185e51cbb25dddd6fd76; artifact 16509994336 SHA-256 `5006e51daca32aaab64c6ca6d1f6c0f62d8008d57664993cb69c9774c5195cb0`, independently rehashed/CRC checked. Nine newly inspected exact bodies from fifteen roots, one unresolved edge; no inspection credit. Hand rotation imports cosf/sinf still unclosed, no synthetic substitute.

Game-mutations run 48761841865 and regression 48761841688 passed on f42675ab4df946692b72146bfa43c8783ec81016. Artifact 16511012957 ZIP SHA-256 `2199705edb8a9e481467108db9a89158436eb5d30e77cd729d497be2517a8162` independently rehashed/CRC checked; evidence `3b750dc54d6c8fd436cb6f3336998b981899210ca77c13daa50b60b5ac1e7742`, fixtures `19be754fbf4491fe6351b13ae8e471706c37e3a0c24b0da7431367d489e5f883`, compiled verdict `35a9ad27ca849fc19a3daa95cc87f9c3107b5d9a7c65d5db4f8f65f1075fb81c`. Five named roots 0xd98190 (empty particles), 0xdba1bc (transmutation disabled), 0xdba01c (nonzero disguise), 0x10e29a8 (no new dance transition), 0xe2d86c (inactive wings), all 32 cases each, zero rejects.

Game-storage run 48762337994 and regression 48762337816 passed on 118ceeb546c7ac3a5cdbf26b77501dda7692f547. Artifact 16510878733 ZIP SHA-256 `652cf03ea2dc59eb32c48cd781f74b31a5d8b31aef6ea287c3b47f963690f2a8` independently rehashed/CRC checked; evidence `a8aad1d574adb9c0ef68b1ba55165f92a2ae808f3f033de3a4247f4c310eca7c`, fixtures `77b114964f8cbf196e9702a9014ac14940be3d6aae77bbc3fdc35eea5a3e9092`, compiled verdict `7d653e47fe24798bb573963a9b1472615ea2267eb807afb773fcd0cc036c1c26`. Five roots 0xa453b4 within-capacity vector assignment, 0x1124a44 preallocated NoodleBowlHat Update, 0xde75c4 and 0x10e3d10 unrotated hand geometry, 0xdba1e4 cached transmutation map. All 160 cases passed, zero rejects. Explicit valid disjoint storage, writable synthetic static descriptor, no rotation imports or insertion; native read/write/trace checks and full region canaries.

Consolidation pins both new artifacts, independently replays all 320 native fixtures and checks compiled verdicts with exact domain labels. Pending aggregate only. Next machine priority: 202 of original 205 indirect calls remain after three verified nested wrappers. Reuse inspection 16507581458. Investigate exact JSON array/object operator target bodies 0xf14298 / 0xf141fc (not yet closed), rather than guessed callbacks. Remaining clock methods include ProfileManager and OtherWingedAngel; preserve allocation and imported trigonometric exclusions. Do not repeat successful native batches.


### Callback-free respawn and initialized JSON index

Catalog 115 succeeded on cd7c5ebc42e4bcd1896d1f3af02e97c49fa99a8f, artifact 16511039399 ZIP SHA-256 `d68683b7ae35682a34d1b02416b11ea096541b3b66441254923f842c52460808`, independently rehashed and CRC checked. 23,474/48,120, 23,485 total entries, 17,033 machine, 13,671 semantic, 7,593 other named, 34,118 compiled machine cases. Catalog 114 export error superseded. Catalog 116 succeeded on 5eea94a1b5853561d9fb6bd36c2094e2e905729b; artifact 16511664231 SHA-256 `9307625f59f4058ddfb744fbb3d023bf5b91c38c369e8c95520905703d7b2fee`, independently rehashed/CRC checked. 23,484/48,120, 23,495 total entries, 17,033 machine, 13,681 semantic, 7,602 other named. Host regression 48762669557 passed. Catalog 117 succeeded and integrated all eleven roots.

Game-respawn run 48763788647 and regression 48763788417 passed on a69e711977802d0633956611adf5a1527799333d. Artifact 16512100514 SHA-256 `62dd4d31c2bab1a0914b91ad78b2a0c5f34ec86baccf091e61f142eb6ad3f0f4`, independently rehashed/CRC checked; evidence `062a990e62a740683d27c2f86f63df2bb0cdfe34106472c9cd74bd33da21f377`, fixtures `9786a2c7611882672835c1b3b4f58f82642485ebf7f525f2a917fc61e3d930d1`, compiled verdict `50e5b9bd4d4e072dffbcda9960db6c3361935ff494605faacb543711aea9227f`. Five named roots 0xe26324, 0xe27974, 0xb58ed0, 0xdd6d18, 0xd987dc; 160 comparisons, no rejects. Conditional no linked avatar, empty particles and nonpositive effect IDs; exact cached matching single-node punch and initialized guard; original timer relocation identity proven with bounded synthetic initialized writable values. No live process or complete method equivalence claim.

JSON target inspection run 48763951304 and regression 48763951180 passed on 5708f31aaf8456ca7a1bbe1b555775061d131ab4. Artifact 16511274199 SHA-256 `ec3a812fd2148b61cdc3779766cca3fd089c7cc985ec550b930d9162ff409200`, independently rehashed/CRC checked; four target bodies and four first-level dependencies, including map find and static initialization. No inspection credit.

JSON index run 48764427631 and regression 48764427672 passed on fd48327c4277f8d6090e63f9c2bf1312171935e3. Artifact 16512086226 SHA-256 `9daa305cc72c42f3dfbf10be37b12e3cc964b31dabe1d0e06888203eec9ff0c6`, independently rehashed/CRC checked; evidence `764f2d6669679768460699f73edb5574c4d84cb06554f139afc14e6561232992`, fixtures `4b820c53e45437881cebf19c1b242c5b1152f3afdab3af1e6753aadd34caa05c`, compiled verdict `f4d9b32bedeb3a108c443bb608f230488296b4b0fc11fcd718b2924b945e929c`. Six roots 0xf1410c, 0xf14184, 0xf14298, 0xf141fc, 0xf13ef8, 0xf13f18, 192 comparisons, no rejects. Exact valid arrays, empty object trees, already initialized static fallback guard, and primary vtable relocations and RTTI chains for JsonArray/JsonObject/JsonString. Nonempty object lookup reaches imported memcmp, and static initialization requires constructor and registration paths: no machine promotion, no arbitrary callbacks or import replacement. Two previously indirect-call candidates are now semantic-only verified; after promotion 200 remain in that original cohort. Independent consolidation pins 352 new cases with conditional metadata, no dependency credit. Next machine priority: actual closed local indirect targets, or exact verified guarded CFG extension, not guessed import targets. Remaining renderer paths requiring allocation/virtual callbacks remain deferred.

### Exact guarded renderer-child machine dispatch

Catalog 117 run 48764827623 and regression 48764827663 succeeded on c335816bbbdbc2c9bc70b1ce00394dadfba08c48. Artifact 16512193288 ZIP SHA-256 `ccef960d6988ea0298c82b1d1d3d83e286326c1d839adf30634fc9b27f03ecc0` independently rehashed/CRC checked. 23,495/48,120, 23,506 total modeled entries, 17,033 machine, 13,692 semantics, 7,613 other named, 34,118 compiled machine comparisons. 728 remaining small instruction extension candidates.

Child dispatch inspection run 48768638085 and regression 48768638015 succeeded on 5bedcde452ba3ce38a63502c60cb718c8489cea4. Artifact 16514260651 ZIP SHA-256 `b29c37caf76fcb82062f548669e2540252de37c4315bbcb9840c683014b2fdcf`, independently rehashed/CRC checked. 32 target bodies, 29 first-level local dependencies, six exact primary tables, two missing owners (MysticTonfaRenderObject::PunchImpl and ubiservices::EventInfoBase). No inspection credit. Original DalsPhasers constructor 0x1080398 establishes child offset 0x258 via six original instructions and exact GOT relocation at 0x1df8400; concrete DalsPhasersRenderObject::Punch table and RTTI single inheritance to TransformItemsPunchImpl, slot 56 target 0x108260c. Constructor and allocator not executed.

Native machine run 48769307268 succeeded on 56c77f9339b107d221f91c2229ae1dbc8e98b3c9, regression 48769307195 passed. Artifact 16514936488 ZIP SHA-256 `d34c7407d9c60c18fc276b6b0cb8eeb5a8d0b568f1c7850cc893fbf8840d08c3` independently rehashed/CRC checked. Three roots 0x1081b08, 0x1081b5c (eight cases each, matching/nonmatching/flagged/null at both image biases), 0x108be60 (two exact initialized concrete receiver cases); 18 direct native/compiled comparisons, full GPR/vector/FP flags, exact read/write sets and control flow, no rejection. Existing leaf 0x108260c is closure-only and not counted again. Coverage `9e8af4d89de3a3eff5279f8a30f8c3eec2f017cc92aa09b793afd1fb57b35e2f`, manifest `c7873f8e55763f14cf67bc768f64f9204ee0370dde7ee9fb1ebcd3b477eb57df`, closure `3e7229168a323e7d983fac1c03a996130719b46ba68369ebc7b3fbbb760d7218`, oracle `2ff295ff6599482cba290a1871bf615672f31838bdcb6d2e1b9ee6cd2dde7c36`, evidence `414328feb330d5df75ae8e1584c76e089144215323732978560372e6279b4917`, fixtures `20a142d108ce6be58df07d0b49251cf68cc873505fd86f19cd1aed4d4b12aa28`, compiled verdict `28ddf3d4dccc523a2801bf7d99fa61404e60134994269af81767d2106d6d7ebe`. Catalog gate re-derives constructor/RTTI/slot/CFG, replays all eighteen fixtures, preserves exact counts and distinct guarded classification. Catalog 118 run 48769731614 pending; projected 23,498/48,120, 17,036 machine lifts and 34,136 machine comparisons.

Next priority: MysticTonfa::LoadAvroPunchType at 0x1118d14; constructor config 0x1117240 has concrete vptr GOT assignments at 0x1dfcca8, 0x1dfb670, 0x1dfe3b8, 0x1e00a38, 0x1df99c0 for offset 0x240. Resolve concrete table identities and exact slot 32, not missing abstract base table. EventInfoBaseProxy::getTimeStamp 0x1499e98: derived EventInfoGameSuspendedStart table slot 24 -> 0x14a6fac and inspect closure/RTTI; abstract base table absent, do not fabricate. ScrollBar 0xa296a8: concrete HorizontalScrollBarComponent slot 32 -> 0xa38bec, verify parent OnAdded pointer assignment before promotion. Reuse artifact 16514260651. 197 original single-indirect-call candidates remain after promotion of these three. No retries of unchanged rejected patterns.

### Verified batch since catalog 86

Six `CL_Vec2<T>::normalize(const CL_Vec2<T>&)` overloads at `0xa015d0`, `0xa01e2c`, `0xa02688`, `0xa02f04`, `0xa037b8`, and `0xa03ed0` were implemented in `05243e91bd644a536e5c7afb0785edc79d38d0e3`. [Run 48600983956](https://github.com/pandorasboy/something_not_interesting/actions/runs/48600983956) passed 192 exact-ELF native/compiled comparisons. Artifact `16430913883` ZIP SHA-256 `86c85ef4c1306ebb87f8a4a6de40cf441f83a2ba8db19eb459bda77abbed8eb3` was downloaded and rehashed by the catalog run. The 192 fixture cases and TSV digest also match a local strict run from the hash-checked inspection words.

All six are semantic-only dynamic starts. The fixture covers a guarded modular 32-bit square/sum, binary32 conversion, binary64 square root and add-half, zero-divisor behavior, integer quotients, and cumulative IXC with FPCR 0. Five roots return packed lanes in X0. The signed-int root writes eight result bytes via X8. The signed negative-residue path through the resolved `sqrt` import is excluded. Exact body hashes, trace bounds, storage assumptions, and the superseded inspection failure are in [the recovery entry](RECOVERY_HANDOFF.md#integer-const-source-vector-normalization).

### Targeted evidence integrated in catalog 88

[Recovery handoff](RECOVERY_HANDOFF.md#targeted-shared-dependency-recovery-after-catalog-87): runs 48605199547 and 48606533444; artifacts 16432702203 and 16432673233, both independently rehashed. Three linked-list, seven facade and thirteen guarded punch roots passed. Catalog 88 independently verifies 17,100 / 48,120. Both semantic regressions passed; no new independent semantic model. The consolidated catalog verifier is committed with both artifact pins.

### Facade/deque evidence integrated in catalog 89

Run [48609734518](https://github.com/pandorasboy/something_not_interesting/actions/runs/48609734518) on `990cbf05fba5c6c39ee8b510fb6c0c5e8b24c4b3`: 24 roots, 48 comparisons, artifact 16434867307, ZIP SHA-256 `3e3c99c42f1e55864409ebcb245fb628aa8d9157ea7a1ddfe2a1bb0c535131b3` (locally rehashed), fixture SHA-256 `2f6ea0f1e7f9e1e46869005bce242ad706890b8ea37b5f36b52daa3f2c6a96b3`. All 21 deque and two feature-switch roots passed, as did JobAggregatePrimaryStoreUpdatesAndSync::startRequest. Final root 0x14ec9e4 passed both seeds in [48610299958](https://github.com/pandorasboy/something_not_interesting/actions/runs/48610299958), artifact 16436301163, ZIP SHA-256 `5b5e69dbb63c102b82879bf96039797b6e22d3e3be557035db449b684300be6e`, fixture SHA-256 `4503f3f3d360188a25e4d94e32c43634e5565b36b7bfb89ca4779a7667c85917`. Both ZIPs independently rehashed and passed CRC checks. Catalog 89 confirms 17,125 modeled dynamic starts, 16,907 lifts, 33,808 comparisons and 183 remaining bulk rejections.

## 2. Resume priorities

| Priority | Target | Next action |
|---|---|---|
| Consolidation | Catalogs 119 and 120 | Check runs 48777630922 and 48778371585 and regression 48778371632. On success download latest exact archive, rehash/CRC, update checkpoint from actual summary. On failure inspect exact assertion, do not re-run successful native batches. |
| Renderer shared closures | 29 remaining of the 77 inspected roots | Reuse 16518245139, exclude all accepted addresses. Examine PhoenixScarf, PeacockWings, HarvestShawl, Weird, ComidaCrusher and shared local helper dependencies; preserve exact bounded no-allocation paths and exclude arbitrary virtual dispatch. |
| Scrollbar typed receivers | 0xa296a8 GetPosition / 0xa296e0 GetSize | Reuse concrete-dispatch artifact 16517756256: inspect actual factory/constructor chain 0xa2971c, 0xa29bf8, 0xa297a4, 0xa38378, 0xaf5828; prove child 0x168 and vptr slots, not guessed receivers. |
| Small instruction extensions | Remaining short candidates after 11 named geometry models | Inspect meaningful DronesPunch lambda arithmetic, steady clock conversion, or unsupported FP/log forms only with exact domains. RET-only destructors, debug traps and unsupported exception handlers are not automatic promotion. |
| Other prior dependency/CFG work | Deferred game methods, containers, inherited dispatch and allocator-dependent methods | Reuse prior pinned evidence, avoid unchanged rejected paths. |
| Durable inputs | Pinned baseline and historic artifacts | Keep private copies outside tracked tree and check hashes/expiry before reuse. |

## 3. Start in either environment

### Codex CLI / IDE / local checkout

If not already cloned and authenticated, use a normal authorized Git/GitHub checkout. In the repository:

```sh
git status --short
git fetch origin decomp-4.03
git switch decomp-4.03
git pull --ff-only origin decomp-4.03
git rev-parse HEAD
gh auth status
gh run view 48778371585 --repo pandorasboy/something_not_interesting
```

If the working tree has changes or a divergence, preserve them and reconcile rather than discarding or force-pulling. A local authorized ELF is optional for reading documentation and writing code, but required for local native verification. Set its path yourself; do not put the URL or credentials into the repository. Example POSIX shell setup (replace the path):

```sh
ELF=/absolute/private/path/to/libgrowtopia.so
printf '%s  %s\n' '594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52' "$ELF" | sha256sum -c -
python3 -m venv "$HOME/.cache/gt403-venv"
"$HOME/.cache/gt403-venv/bin/python" -m pip install unicorn==2.1.4
cmake -S decomp/reconstruction -B build/reconstruction -DCMAKE_BUILD_TYPE=Release
cmake --build build/reconstruction --parallel 2
ctest --test-dir build/reconstruction --output-on-failure
```

Use GNU/LLVM AArch64 disassembly tooling as specified by the workflow. Reproduce the relevant native batch's exact Python arguments and C++ compile flags from its workflow (substitute private cache locations for RUNNER_TEMP). Do not assume that the full catalog accepts only the latest catalog ZIP; it also requires the individually pinned historical inputs.

### ChatGPT web / Codex cloud

Use the GitHub connection to open this exact repository and branch, fetch the current head and this file, inspect source/workflows and retrieve authorized Actions artifacts. If the original ELF is not available in that environment, use the existing hash-gated Actions workflows rather than asking for a public binary upload. A connector, checkout, local cache, runner or cloud branch is not guaranteed to have the same filesystem as another environment. If cloud work returns a PR, merge it into the active branch after reviewing the result before resuming in web; until then record its exact branch/PR/commit as pending.

## 4. Pinned evidence and portability

The canonical complete input map (artifact IDs, run IDs, output paths, tool versions and catalog invocation) is [../.github/workflows/reconstruction-catalog.yml](../.github/workflows/reconstruction-catalog.yml). Read it instead of maintaining a competing long pin list. The most frequently needed inputs are:

| Input | Run | Artifact |
|---|---:|---:|
| Baseline Ghidra export | 48154135393 | 16220482986 |
| Control flow summary | 48251230354 | 16262232972 |
| Leaf source / native fixtures | 48385690040 | 16325867956 |
| Direct call source / native fixtures | 48389033359 | 16328670471 |
| ELF data provenance | 48309832173 | 16287907113 |
| Latest verified catalog (118) | 48769731614 | 16515872869 |

With an authenticated `gh` CLI and appropriate repository/artifact permissions, download the exact catalog archive (rather than using a previously mounted chat file):

```sh
umask 077
CACHE="$HOME/.cache/gt403-private"
mkdir -p "$CACHE"
gh api repos/pandorasboy/something_not_interesting/actions/artifacts/16515872869/zip > "$CACHE/catalog-118.zip"
printf '%s  %s\n' 'f46ccec37b5458bcef4280d93c9e819d330ac0862173ce4c2b724c054e0a1dee' "$CACHE/catalog-118.zip" | sha256sum -c -
mkdir -p "$CACHE/catalog-118"
unzip -q "$CACHE/catalog-118.zip" -d "$CACHE/catalog-118"
```

If the runner's signed download redirect is blocked in Cloud, the connected GitHub artifact download can supply the same archive. Verify its digest after materializing it in private workspace storage. Use the current IDs/hashes when this checkpoint advances. Verify archive hashes before extracting; check archive entries and keep input/output directories separate. For other artifacts, retrieve the exact ID from the workflow and its digest from the artifact metadata or evidence log. A download can fail because of authentication, permissions or expiry. The original baseline is documented to expire 2027-01-07 21:33 UTC; other historical artifacts may expire earlier than the latest catalog. Actions retention is finite, and the repository does not embed the raw evidence. Preserve all required archives in an authorized private backup before expiry; this document does not assert that a backup has already been created. If needed, restore verified identical bytes or regenerate and separately verify new evidence, then explicitly repin. Never silently reuse a stale or different input. Do not distribute the ELF, secrets, or raw outputs outside authorized access.

## 5. Handoff update template

At the end of each session replace sections 1–2 with the new verified checkpoint and next targets (keep verified old details in RECOVERY_HANDOFF.md), and maintain this short status:

- Verified baseline: commit, run number and ID, artifact ID and ZIP digest, ELF identity.
- Changes since baseline: code commits, accepted addresses/counts, separate machine and semantic cases, domains and evidence paths.
- Pending: actual branch/PR, commit/run IDs and last observed state; last successful test or exact failure; next command or fix. If none, say none.
- Rejections / blockers: exact addresses, reasons and what materially changed or still needs evidence. Never award pending or rejected credit.
- Next batch: a concrete actionable target, relevant script/workflow, and artifact inputs.

A fresh agent should be able to act after reading this file, AGENTS.md, and the latest evidence without the previous chat. The remote branch is the shared checkpoint; push authorized local changes or merge the cloud PR before switching environments.
