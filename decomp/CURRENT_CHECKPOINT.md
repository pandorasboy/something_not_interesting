# Current reconstruction checkpoint — resume here

**Updated:** 2026-12-10 (catalog 85). **Active branch:** `decomp-4.03`. **Repository:** `pandorasboy/something_not_interesting`.

This is the compact, current handoff. Read [../AGENTS.md](../AGENTS.md). [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md) is the chronological evidence history. Actual remote commits, completed runs and validated catalog artifacts take precedence over older notes.

## 1. Latest verified state

| Field | Value |
|---|---|
| Verified catalog/code commit | `f360c6d47d0a003e58782b0ec3752e769cef5835` |
| Pending CL_Angle diagnostic commit | `b3c579cdade8055d5e7aa0493c0cb533ab168b9e` (diagnostic workflow/script; no native credit yet) |
| Catalog run | [85 / 48584007463](https://github.com/pandorasboy/something_not_interesting/actions/runs/48584007463) — success |
| Semantic regression | [48584007362](https://github.com/pandorasboy/something_not_interesting/actions/runs/48584007362) — success |
| Catalog artifact | `16423372529`, `gt403-native-catalog` |
| Catalog ZIP SHA-256 | `e0e53156a686b3e8aa05bd90fd81e2d45086885a0891bb6b3d24a1487f416665` (downloaded and rehashed) |
| Catalog artifact expiry | 2027-01-09 15:45:57 UTC |
| Original ELF SHA-256 | `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52` |
| Pending work | CL_Angle normalization at `0x9f1530` / `0x9f1580`; initial exact replay stopped at an out-of-extent tail target `0x979310`. No credit claimed. |

| Measure | Verified count |
|---|---:|
| Distinct defined dynamic starts | 48,120 |
| Modeled defined dynamic starts | 17,069 (35.47%) |
| Remaining defined dynamic starts | 31,051 |
| Machine lifts | 16,859 |
| Semantic models | 4,919 |
| Other/non-library named semantic models | 1,492 |
| Native/compiled machine-oracle cases | 33,712 |
| Actual immutable-data-backed models | 192 |
| Distinct bulk candidates / accepted / rejected | 1,832 / 1,601 / 231 |
| Unmodeled dependency/type / complex CFG / small extension routes | 28,443 / 1,770 / 838 |

The catalog also contains 57,572 native text entries and 17,080 unique modeled entries including entries outside the dynamic-start denominator. Do not mix these counts. Route labels overlap other semantic work and are not independent implementation counts.

### Verified batches since catalog 84

| Batch | Verification | Catalog effect |
|---|---|---|
| `TurnAngleToward_Degrees` at `0xa55e6c` | Exact 148-byte body replay: [run 48583795574](https://github.com/pandorasboy/something_not_interesting/actions/runs/48583795574), artifact `16423417902`, ZIP SHA-256 `9d5c3e81965d0d0cf9e2695a7c363393572b7d8796889621ec62b401f90f23be`; all 5,184 native/compiled angle cases pass. Cached fixture TSV also passes local strict C++ replay. | Standalone typed replay/evidence; no machine-root increase. |
| Five `std::deque` distance wrappers | [Run 48584007664](https://github.com/pandorasboy/something_not_interesting/actions/runs/48584007664), artifact `16420909835`, ZIP SHA-256 `5f1ddb374a45117a29df84e5c157e97d5c93f215bf09b56f92d6d12986e59f46`; 80 exact-closure native replays and 80 C++ comparisons. Re-run locally from cached call/catalog artifacts: 80/80 pass. | Five additional semantic models; roots already had machine lifts, so no new dynamic starts. Catalog 85 reports 4,919 semantic models. |

`TurnAngleToward_Degrees` is bounded to the recorded finite binary32/signed-zero and nonnegative-step grid, FPCR 0, the three exact immutable literals, and the observed pointer read/write set. The deque fixture models iterator fields and block sizes only; it does not claim the full libstdc++ ABI or arbitrary invalid iterators.

## 2. Resume priorities

| Priority | Target | Next action |
|---|---|---|
| Pending angle candidate | `CL_Angle::normalize()` (`0x9f1530`) and `normalize_180()` (`0x9f1580`) | Initial workflow run [48584766306](https://github.com/pandorasboy/something_not_interesting/actions/runs/48584766306) failed before fixtures: exact decode found a tail target at `0x979310` outside the symbol extent. Resolve its section/symbol/relocation and replay the exact reachable code before changing or promoting the model. |
| Shared fixture recovery | Facade/configuration roots `0x15218b0` (9 roots) and `0x15261b4` (5); guarded punch callers of `0xa55e6c` | Recover exact pointer topology and coherent inputs. Preserve exact closures, memory access sets, FP domains and budgets. |
| Containers | Linked-list distance/size and remaining deque fixtures | Reconstruct exact access topology; keep reject reasons. |
| Indirect dispatch and instruction extensions | Inherited primary-vtable provenance, bounded memory-derived selectors, and remaining small instruction extensions | Use fresh catalog 85 inventory and prove exact selectors/targets and defaults; do not repeat failed searches unchanged. |
| Durable inputs | Pinned baseline and historic artifacts | Keep private copies outside the tracked tree; verify hashes and expiry before reuse. |

The latest reconstructed bulk rejection set remains 231 after accepted roots are removed. Do not count the pending angle-normalize draft as a promotion. See [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md) for the exact failure and run history.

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
gh run view 48584007463 --repo pandorasboy/something_not_interesting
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
| Latest catalog (85) | 48584007463 | 16423372529 |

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
