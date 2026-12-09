# Whole native reconstruction inventory

The catalog joins the verified original ELF, the pinned baseline export, the completed control-flow summary and the independently tested native leaf source artifact. Every .text entry is tracked by exact ELF and Ghidra address. Original and candidate C paths remain separate; nothing is automatically promoted.

Direct BL and possible B tail-reference edges are decoded from baseline Ghidra-assigned ranges. They are incomplete candidate dependencies: indirect calls and unresolved instruction ranges are not recovered by this pass, and assigned ranges can include data or inaccurate boundaries. Strongly connected components and leaf-first dependency depth aid reconstruction ordering; do not treat them as proven native call graphs.

Outputs:

- native-functions.tsv: all 57,572 native .text entry records, original and candidate evidence paths, machine and semantic model status, dependency metrics.
- direct-edges.tsv: direct branch/call candidates, including linkage entries and unknown targets.
- scope-inventory.tsv: class/namespace-like grouping derived from symbol spelling.
- reconstruction-queue.tsv: remaining named-source work, ordered by evidence and dependency depth.
- next-evidence-batch.tsv and evidence/: 100 bounded native entry evidence bundles, starting with AdvanceSong, Preload and Play; exact original symbol-range disassembly and available pseudocode.
- catalog-summary.json: exact counts and deduplicated model overlap; never a source-equivalence percentage.

Source generation and semantic reconstruction use separate counts. Original artifacts are immutable. The workflow never uploads the original ELF or a Ghidra database. Artifact IDs are deliberately pinned to known runs; update them only after verification. Save durable copies before the Actions retention period expires.
