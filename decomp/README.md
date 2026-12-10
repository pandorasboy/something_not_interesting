# Growtopia 4.03 ARM64 reconstruction

Start with [../AGENTS.md](../AGENTS.md) and [CURRENT_CHECKPOINT.md](CURRENT_CHECKPOINT.md), then the relevant latest entries of [RECOVERY_HANDOFF.md](RECOVERY_HANDOFF.md). [STATUS.md](STATUS.md) and [manual/audio-renderer-001.md](manual/audio-renderer-001.md) preserve earlier evidence and are not the current queue. This directory is separate from the working QoL build. The supplied ELF is an external local input, not committed here. Only publish material you are entitled to redistribute; making a repository private later does not revoke public copies.

## Reproducible inventory and export

Requirements: Python 3, GNU readelf, c++filt, Ghidra with its required JDK. Use a local path to the exact supplied binary, verified by SHA-256 in STATUS.md.

From the repository root:

```sh
python3 decomp/tools/inventory.py /path/to/libgrowtopia.so /path/to/output/symbols.tsv
mkdir -p /path/to/ghidra-project /path/to/output/functions
"$GHIDRA_HOME/support/analyzeHeadless" /path/to/ghidra-project gt403 \
  -import /path/to/libgrowtopia.so -scriptPath "$PWD/decomp/tools" \
  -postScript ExportFunctions.java /path/to/output/functions
```

For a subsequent run on the existing analyzed project, use `-process libgrowtopia.so -noanalysis` in place of `-import /path/to/libgrowtopia.so` (use the actual imported program name).

The exporter writes one JSONL record per analyzed internal function: entry, qualified name, body size, status, pseudocode or error. Successful files are atomically checkpointed individually; failures are stored separately and retried. The manifest pins binary SHA-256 and Ghidra version. This is a starter exporter, not a verified run; validate it against the installed Ghidra release before bulk export. Keep the analysis project and outputs outside the checkout. Inventory counts are not the Ghidra coverage denominator: aliases, thunks and unnamed discovered functions differ.

## Documentation convention

Every manual reconstruction must include binary hash or link to the pinned identity, ELF virtual address, symbol, size, instruction evidence, observed semantics, inferred types, dependencies, uncertainty, and verification status. Do not label decompiler output original source. Track reviewed functions separately from generated pseudocode, and record failed/timeout functions explicitly. Update CURRENT_CHECKPOINT.md in place and append detailed evidence to RECOVERY_HANDOFF.md after every substantive batch, including the exact next task and commit/run references. STATUS.md is retained as historical evidence.

Suggested subsystem sequence: audio and timing; world/rendering; UI; resource loading; physics; networking; remaining application and third-party runtime. Never substitute a guessed body for an unreviewed function.

## GitHub Actions runner

The branch contains .github/workflows/ghidra-decomp.yml, pinned to the official Ghidra 12.1.4 release and its SHA-256. Every matching push runs a real synthetic ARM64 decompiler smoke test. Full analysis requires a repository Actions secret named GT403_BINARY_URL with an HTTPS URL that returns the exact authorized ELF. Do not use a public upload of the original binary just to satisfy the input. The URL is never printed; the downloaded file is checked against the pinned hash. The raw binary and Ghidra project database are not included in artifacts. **Artifacts containing decompiled code on a public repository may themselves be publicly accessible to signed-in GitHub users; supply the URL only if authorized to publish these outputs.**

After adding the secret, rerun the Ghidra job from Actions or push a new change to the workflow/tools on this branch. GitHub's manual dispatch UI normally requires the workflow on the default branch, which is intentionally unchanged. The full job exports the dynamic symbol inventory, a manifest, all analyzed internal function pseudocode records, failed records, exact missing address list and coverage JSON. It uploads a compressed artifact even if the decompiler times out or fails (provided artifact packaging runs). A successful full run requires every planned function to have nonempty decompiled output. The initial workflow is not an automatic semantic verification or C++ reconstruction. Coverage is measured against Ghidra-discovered functions, not dynamic symbol aliases. A timed-out run can be resumed locally by extracting the output to the same output path, using the identical Ghidra version and input, reanalyzing and reusing the export directory; automatic inter-run artifact restore is not implemented. Keep downloaded artifacts beyond their 30-day retention.
