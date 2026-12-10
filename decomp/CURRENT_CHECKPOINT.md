# Current reconstruction checkpoint — resume here

**Updated:** 2026-12-10 (catalog 84). **Active branch:** `decomp-4.03`. **Repository:** `pandorasboy/something_not_interesting`.

This file is the compact, current handoff for Codex and ChatGPT web. Update it in place after each meaningful batch. [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md) is the append-only evidence history; [STATUS.md](STATUS.md) contains older milestones. Actual remote HEAD, completed Actions results and validated catalog contents take precedence if these documents lag. Read [../AGENTS.md](../AGENTS.md) for the shared rules.

## 1. Latest verified state (not a pending projection)

| Field | Value |
|---|---|
| Last verified code/catalog commit | `f150831efa51bf036151d9632ab22fdd264658b6` |
| Previous handoff-only commit | `5d9519635d9b701728c8fd0afad8359127636273` |
| Catalog run | [84 / 48578035640](https://github.com/pandorasboy/something_not_interesting/actions/runs/48578035640) — success |
| Semantic regression | [48578035234](https://github.com/pandorasboy/something_not_interesting/actions/runs/48578035234) — success |
| Catalog artifact | `16421755083`, `gt403-native-catalog` |
| Catalog ZIP SHA-256 | `ed67249380cfd1da01561147295586065c5a140558a18be416cfa1ff76bc428d` (rechecked from the downloaded ZIP) |
| Catalog artifact expiry | 2027-01-09 15:18:05 UTC (check live metadata before use) |
| Original ELF SHA-256 | `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52` |
| Pending promotion / unfinished code batch | None at this checkpoint |

| Measure | Verified count |
|---|---:|
| Distinct defined dynamic starts (denominator) | 48,120 |
| Modeled defined dynamic starts (union) | 17,069 (35.47%) |
| Remaining defined dynamic starts | 31,051 |
| Machine lifts | 16,859 |
| Semantic models | 4,914 |
| Other/non-library named semantic models | 1,492 |
| Native/compiled machine-oracle cases | 33,712 |
| Actual immutable-data-backed models | 192 |
| Distinct bulk candidates / accepted / rejected | 1,832 / 1,601 / 231 |
| Unmodeled dependency/type / complex CFG / small extension routes | 28,443 / 1,770 / 838 |

The catalog also contains 57,572 native text entries and 17,080 unique modeled entries including entries outside the dynamic-start denominator. Do not mix these counts. The 9,441 unmodeled non-dynamic boundary/type review entries are separate. Route labels can overlap named-semantic work and are not independently verified implementation counts.

### Changes since catalog 81

| Batch | Native replay | Accepted evidence |
|---|---|---|
| Tile query models at `17b59b2` | [48576923235](https://github.com/pandorasboy/something_not_interesting/actions/runs/48576923235), artifact `16420167912` | Four new modeled starts, 872 cases. Exact original bodies and PLT relocation identities with synthetic callees. ZIP SHA-256 `15c8ae39114803ac791674013d0feab2fd298c648859fba1e4ce83804be14b76`. |
| Clothing query models at `47794e0` | [48577759034](https://github.com/pandorasboy/something_not_interesting/actions/runs/48577759034), artifact `16421035060` | Seven named models overlapping verified machine lifts, 1,302 cases. Exact locally bound original closures with isolated object fixtures. ZIP SHA-256 `a2299c86c229d7979af30b94ce8c5bf3cf6b4ca0d54a662afe9d38598b407fea`. |

Both ZIPs were downloaded and hashed, and both compiled runners passed again locally against the downloaded fixtures. Host release build and all 21 CTest tests passed. See the latest recovery handoff for individual addresses, domain limits, and rejected evidence.

## 2. Resume priorities

Select work using the latest `automation-inventory.tsv`, `native-functions.tsv`, `next-evidence-batch.tsv`, `reconstruction-queue.tsv`, and actual rejection artifacts. Prefer newly solvable shared dependencies and meaningful named game methods; do not blindly rerun old queues.

| Priority | Concrete next target | Evidence/action |
|---|---|---|
| Shared fixture recovery | Start with `TurnAngleToward_Degrees` (`0xa55e6c`) and its callers. Five punch roots fail its input guard at `0xa55e78`. Eight additional avatar roots stop inside its loop at `0xa55ecc`, `0xa55ed0`, or `0xa55ed4`. | Use the exact closure and immutable reads in artifact `16410486587`. Trace each caller's source for current angle, target and delta, then test coherent finite bounded inputs. Keep the guarded FP domain and instruction budget. The facade/config PCs `0x15218b0` (9 roots) and `0x15261b4` (5) are a separate topology batch. |
| Container dependencies | Linked-list distance/size, deque iterator failures | Recover precise access topology; preserve reject reasons; use exact original helper extents. |
| Indirect dispatch | Inherited primary-vtable provenance, memory-derived bounded selectors | Prove owner/address point/relocation/field origin and executed targets; verify branch and default behavior; no guessed target set. |
| Instruction and named semantics | 838 small extension candidates; meaningful avatar, tile/world, particle, rendering, UI methods | Rank shared unsupported encodings from fresh inventory, add microtests and full roots; independently compare typed models. |
| Durable infrastructure | Archive expiring pinned inputs privately; reduce redundant workflow triggers when justified | See section 4; do not move or replace historic evidence silently. |

Already completed: exact immutable object and identical tree-helper retries; forward primary-vtable CFG; exact FDE closed dependencies; scheduled and signed-word switch tables with 13 roots and 1,194 machine cases; named origin/ratio and scheduled-switch methods, including 2,451 independent typed cases. Do not repeat the compact-only or exact relocation-only indirect searches unchanged: both yielded zero new accepted roots. The latest 231 bulk rejects must remain excluded until a substantive new fixture/decoder/dependency proof passes.

Relevant last-stage rejection artifacts: expanded provenance `16410486587`, FDE `16411540172`, object/tree `16412659186`, forward virtual `16413656319`, immutable retry `16415477080`. Reconstruct the pending rejection set by removing accepted manifest roots before adding each later reject set; never sum repeated rows. Full history and exact hashes are in [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md).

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
gh run view 48578035640 --repo pandorasboy/something_not_interesting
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
| Latest catalog (84) | 48578035640 | 16421755083 |

With an authenticated `gh` CLI and appropriate repository/artifact permissions, download the exact catalog archive (rather than using a previously mounted chat file):

```sh
umask 077
CACHE="$HOME/.cache/gt403-private"
mkdir -p "$CACHE"
gh api repos/pandorasboy/something_not_interesting/actions/artifacts/16421755083/zip > "$CACHE/catalog-84.zip"
printf '%s  %s\n' 'ed67249380cfd1da01561147295586065c5a140558a18be416cfa1ff76bc428d' "$CACHE/catalog-84.zip" | sha256sum -c -
mkdir -p "$CACHE/catalog-84"
unzip -q "$CACHE/catalog-84.zip" -d "$CACHE/catalog-84"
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
