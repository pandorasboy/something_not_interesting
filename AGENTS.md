# Agent instructions — Growtopia 4.03 reconstruction

These instructions apply to this repository on `decomp-4.03`. They are shared by Codex, ChatGPT web and any other coding environment. They do not depend on a previous conversation.

## New-chat resume prompt

Copy this into any new GitHub-connected chat; no prior chat history is required:

> Continue the Growtopia 4.03 reconstruction in GitHub repository `pandorasboy/something_not_interesting`, branch `decomp-4.03`. Read `AGENTS.md`, `decomp/CURRENT_CHECKPOINT.md` and `decomp/RECOVERY_HANDOFF.md`. Verify the remote state, continue implementation and testing autonomously, and commit updated checkpoint and handoff files before finishing.

The repository is the durable source of truth. The top section of CURRENT_CHECKPOINT.md and the most recent section of RECOVERY_HANDOFF.md contain the active pins and next candidates. Do not rely on cached conversation counts; verify HEAD, runs and artifacts first.

## Resume in this order

1. Verify the actual remote branch HEAD, local checkout/working tree (if applicable), latest commits, and recent Actions results. The active branch is `decomp-4.03`; do not change the default branch or the separate QoL build.
2. Read [decomp/CURRENT_CHECKPOINT.md](decomp/CURRENT_CHECKPOINT.md), the short authoritative resume record, then the relevant latest entries of [decomp/RECOVERY_HANDOFF.md](decomp/RECOVERY_HANDOFF.md). Read [decomp/README.md](decomp/README.md), [decomp/reconstruction/README.md](decomp/reconstruction/README.md), and [catalog/README.md](decomp/reconstruction/catalog/README.md) as needed for the subsystem. [decomp/STATUS.md](decomp/STATUS.md) is historical evidence; do not restart an obsolete queue.
3. Reconcile the resume record with actual remote commits, Actions conclusions, and the newest successfully integrated catalog's `catalog-summary.json`. If the handoff lags, identify verified changes and pending work before proceeding. A failed or merely running catalog does not supersede a successful checkpoint.
4. When the user says "continue", start the next substantive implementation batch, not a report-only turn. Prefer related roots that share a proven dependency, instruction family, or coherent fixture; balance breadth with named game methods. Don't repeat an unchanged failed experiment or already successful full workflow without a reason.

## Scope and evidence rules

- Authorized input: ELF64 little-endian AArch64, exact SHA-256 `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52`, size 31,481,784 bytes. Use the exact authorized input only. Do not fetch an arbitrary replacement, disclose the Actions secret `GT403_BINARY_URL`, or commit/upload the original binary or raw Ghidra exports. Keep sensitive inputs, backups and temporary artifacts private and outside the tracked tree; obey authorization/redistribution constraints.
- ELF virtual addresses are canonical; Ghidra addresses have image base 0x100000. Count distinct defined dynamic function starts (48,120), not aliases, PLT stubs, closure-only dependencies, or raw Ghidra records. Deduplicate machine/semantic overlaps. Additional fixture cases are evidence, not new functions.
- Exact original instruction bytes, independently proven extent/relocation/target identity, native replay and compiled C++ comparison are required for new machine promotions. Named semantics require independent implementation and targeted native comparison, not merely renaming a machine model. State bounded domains, actual read/write behavior, synthetic bindings, excluded branches, uncertainty and rejection diagnostics. Never infer complete original source, ABI, class layout, or runtime equivalence from finite fixtures. Keep synthetic writable globals, conditional virtual/import bindings and immutable original bytes distinct.
- Preserve pinned historical inputs, manifests, negative evidence and previous verified promotions. Do not relax tests, omit mismatches, invent artifact IDs/hashes, or rewrite passing evidence to force an increase in coverage. Avoid exposing or bypassing security mechanisms; focus on authorized offline analysis and reconstruction.
- Keep patches limited to the reconstruction and its tests/workflows/docs. No unrelated QoL changes, destructive operations, secret exposure, force pushes, or overwriting another environment's changes.

## Work and verification

Use local filesystem/terminal and an authorized local ELF if available (Codex CLI/IDE); otherwise use the connected GitHub tools and existing Actions workflows (web/cloud). The repository and pinned artifacts, not the chat, are the durable state. See [decomp/CURRENT_CHECKPOINT.md](decomp/CURRENT_CHECKPOINT.md) for concrete setup commands and artifact retrieval.

- Host regression: from repository root, `cmake -S decomp/reconstruction -B build/reconstruction -DCMAKE_BUILD_TYPE=Release`, `cmake --build build/reconstruction --parallel 2`, `ctest --test-dir build/reconstruction --output-on-failure`. Host-only passes do not replace exact native replay.
- For a native batch, inspect the closest existing workflow in `.github/workflows/` and its script in `decomp/reconstruction/`. Use the actual pinned input artifacts, Python/Unicorn versions and C++ flags there. Verify the successful run, downloadable artifact identity/digest, exact addresses, unique roots and case counts before integration into the catalog. Run the relevant compiled tests and merged catalog verification. Keep failed/pending evidence separate.
- Run independent native families concurrently where practical (bounded CI matrix or process pool). Use the shared pinned `decomp/reconstruction/requirements-native.txt` and Python pip wheel cache; download individually SHA-256-pinned artifacts in parallel with `semantic/fetch_pinned_artifacts.sh`. Reuse the latest verified rank/ledger, not an obsolete queue. New incremental verifiers must re-derive and replay every newly claimed root, independently recompile and compare the C++ fixtures, and prove exact disjointness against a pinned successful whole catalog and all earlier verified deltas. Keep the whole-catalog audit separate: report full aggregate and verified union distinctly, never count a delta twice. Aim to consolidate hundreds of verified disjoint roots per expensive full audit where feasible, with a preflight before historical replay; do not omit required historical checks during that audit. Do not cache the authorized ELF, credentials or private inputs.
- Consolidate verified related promotions before a full catalog rebuild. Do not rebuild unchanged expensive stages unnecessarily. If a required artifact is unavailable or expired, record the exact blocker and restore an authorized identical copy or explicitly verified regeneration; never substitute an unrelated artifact.
- Work autonomously across related batches while the environment permits. Avoid stopping after each minor successful fix; finish at a useful verified checkpoint or a concrete blocker. Never claim asynchronous work, tests not run, or results not obtained. Keep user updates concise.

## Finish / hand off (required)

Before ending a work session, update `decomp/CURRENT_CHECKPOINT.md` **in place** with the latest verified baseline, new/pending changes, actual run/artifact IDs and SHA-256s, test results, counts, rejected work and specific next targets. Append the detailed evidence to `decomp/RECOVERY_HANDOFF.md` as an audit trail; keep its top pointer current. If interrupted before verification, keep the previous verified baseline and record the pending commit/run, exact next command, observed failure and unpromoted candidates. Never mark pending work verified.

Commit coherent code/tests/docs to the active branch when authorized and supported. Fetch/check HEAD immediately before writing; use non-force updates. If a cloud task can only create a PR or its own branch, base it on `decomp-4.03`, include the checkpoint, and record the PR/branch and merge status; do not claim it is on the active branch until merged. Local unpushed files are invisible to the web environment. Report the final reachable commit, verified counts, new evidence, failures and next task. The next agent must be able to resume without reading the conversation.
