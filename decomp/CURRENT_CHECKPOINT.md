# Current reconstruction checkpoint — resume here

**Updated:** 2026-12-10 (catalog 87). **Active branch:** `decomp-4.03`. **Repository:** `pandorasboy/something_not_interesting`.

This is the compact, current handoff. Read [../AGENTS.md](../AGENTS.md). [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md) is the chronological evidence history. Actual remote commits, completed runs and validated catalog artifacts take precedence over older notes.

## 1. Latest verified state

| Field | Value |
|---|---|
| Verified catalog/code commit | `a3688992bdd027332537a85f17b75aca500de3b3` |
| Catalog run | [48601141570](https://github.com/pandorasboy/something_not_interesting/actions/runs/48601141570), workflow run #89 |
| Semantic regression | [48601141807](https://github.com/pandorasboy/something_not_interesting/actions/runs/48601141807), 21/21 tests passed. Local Release CTest also passed 21/21. |
| Catalog artifact | `16430028979`, `gt403-native-catalog` |
| Catalog ZIP SHA-256 | `c15b70faf5276af2af8f5a74ee9c22d849697215a4e1485d5f65f18046a52f3e` (upload log and artifact metadata agree; connector download succeeded) |
| Catalog artifact expiry | 2027-01-09 17:11:05 UTC |
| Original ELF SHA-256 | `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52` |
| Pending integration or verification | 23 targeted machine roots passed exact replay (46 comparisons), pending consolidated catalog integration. See the new recovery entry below. |

| Measure | Verified count |
|---|---:|
| Distinct defined dynamic starts | 48,120 |
| Modeled defined dynamic starts | 17,077 (35.49%) |
| Remaining defined dynamic starts | 31,043 |
| Machine lifts | 16,859 |
| Semantic models | 4,927 |
| Other/non-library named semantic models | 1,500 |
| Compiled native machine-oracle cases | 33,712 |
| Actual immutable-data-backed models | 192 |
| Distinct bulk candidates / accepted / rejected | 1,832 / 1,601 / 231 |
| Unmodeled dependency/type / complex CFG / small extension routes | 28,435 / 1,770 / 838 |

The catalog contains 57,572 native text entries and 17,088 unique modeled entries when counting entries outside the dynamic-start denominator. Triage routes and semantic hints overlap.

### Verified batch since catalog 86

Six `CL_Vec2<T>::normalize(const CL_Vec2<T>&)` overloads at `0xa015d0`, `0xa01e2c`, `0xa02688`, `0xa02f04`, `0xa037b8`, and `0xa03ed0` were implemented in `05243e91bd644a536e5c7afb0785edc79d38d0e3`. [Run 48600983956](https://github.com/pandorasboy/something_not_interesting/actions/runs/48600983956) passed 192 exact-ELF native/compiled comparisons. Artifact `16430913883` ZIP SHA-256 `86c85ef4c1306ebb87f8a4a6de40cf441f83a2ba8db19eb459bda77abbed8eb3` was downloaded and rehashed by the catalog run. The 192 fixture cases and TSV digest also match a local strict run from the hash-checked inspection words.

All six are semantic-only dynamic starts. The fixture covers a guarded modular 32-bit square/sum, binary32 conversion, binary64 square root and add-half, zero-divisor behavior, integer quotients, and cumulative IXC with FPCR 0. Five roots return packed lanes in X0. The signed-int root writes eight result bytes via X8. The signed negative-residue path through the resolved `sqrt` import is excluded. Exact body hashes, trace bounds, storage assumptions, and the superseded inspection failure are in [the recovery entry](RECOVERY_HANDOFF.md#integer-const-source-vector-normalization).

### New targeted evidence (pending catalog integration)

[Recovery handoff](RECOVERY_HANDOFF.md#targeted-shared-dependency-recovery-after-catalog-87): runs 48605199547 and 48606533444; artifacts 16432702203 and 16432673233, both independently rehashed. Three linked-list, seven facade and thirteen guarded punch roots passed. Projected aggregate 17,100 / 48,120; do not award until the catalog succeeds. Both semantic regressions passed; no new independent semantic model. The consolidated catalog verifier is committed with both artifact pins.

## 2. Resume priorities

| Priority | Target | Next action |
|---|---|---|
| Shared fixture recovery | Four remaining facade/configuration roots | 0x1489a98 and 0x14a9454: prove manager +0x358. 0x14d5f30 and 0x14ec9e4: establish exact image/relocation provenance. Read retry diagnostics; do not rerun unchanged 23 successful roots. |
| Guarded FP recovery | 13 punch callers verified | Do not repeat the successful bounded fixtures; select new game-specific independent semantic candidates and prove domains. |
| Containers | Remaining deque fixtures | Three linked-list roots are verified; select new roots from latest catalog/rejection diagnostics. |
| Indirect dispatch and instruction extensions | Inherited primary-vtable provenance, memory-derived selectors, and remaining small instruction extensions | Prove selectors, targets and defaults from the current inventory before replay. |
| Durable inputs | Pinned baseline and historic artifacts | Keep private copies outside the tracked tree and verify hashes and expiry before reuse. |

Direct Cloud CLI access to the artifact storage redirect returned HTTP 403. The GitHub connector downloaded the new catalog archive and the GitHub Actions runner independently rehashed the pinned baseline and the new native evidence. The new catalog ZIP digest above is verified against GitHub's upload log and metadata. A local ZIP rehash remains available when the downloaded archive can be materialized in the checkout environment.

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
gh run view 48601141570 --repo pandorasboy/something_not_interesting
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
| Latest catalog (87) | 48601141570 | 16430028979 |

With an authenticated `gh` CLI and appropriate repository/artifact permissions, download the exact catalog archive (rather than using a previously mounted chat file):

```sh
umask 077
CACHE="$HOME/.cache/gt403-private"
mkdir -p "$CACHE"
gh api repos/pandorasboy/something_not_interesting/actions/artifacts/16430028979/zip > "$CACHE/catalog-87.zip"
printf '%s  %s\n' 'c15b70faf5276af2af8f5a74ee9c22d849697215a4e1485d5f65f18046a52f3e' "$CACHE/catalog-87.zip" | sha256sum -c -
mkdir -p "$CACHE/catalog-87"
unzip -q "$CACHE/catalog-87.zip" -d "$CACHE/catalog-87"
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
