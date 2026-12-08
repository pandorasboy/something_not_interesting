# Growtopia 4.03 ARM64 reconstruction

Start with [STATUS.md](STATUS.md), then [manual/audio-renderer-001.md](manual/audio-renderer-001.md). This directory is separate from the working QoL build. The supplied ELF is an external local input, not committed here. Only publish material you are entitled to redistribute; making a repository private later does not revoke public copies.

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

Every manual reconstruction must include binary hash or link to the pinned identity, ELF virtual address, symbol, size, instruction evidence, observed semantics, inferred types, dependencies, uncertainty, and verification status. Do not label decompiler output original source. Track reviewed functions separately from generated pseudocode, and record failed/timeout functions explicitly. Update STATUS.md after every batch, including the exact next task and commit reference where available.

Suggested subsystem sequence: audio and timing; world/rendering; UI; resource loading; physics; networking; remaining application and third-party runtime. Never substitute a guessed body for an unreviewed function.
