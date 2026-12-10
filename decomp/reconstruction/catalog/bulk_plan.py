#!/usr/bin/env python3
"""Deterministic batch planning from an existing verified native inventory.

Candidate ranking only. No model, machine-lift, ABI or equivalence credit.
Does not require an ELF, runner setup, or a complete catalog rebuild.
"""
import argparse
import collections
import csv
import json
import pathlib

SIZE_ORDER = {"le16": 16, "le64": 64, "le256": 256, "le1024": 1024,
              "gt1024": 1025, "unknown": 100000}
TIERS = ("short_straightline", "bounded_local_candidate",
         "short_dependency_review", "dependency_type_review", "complex_cfg")
DEPENDENCY = {"direct_call", "direct_jump", "indirect_call", "indirect_jump",
              "pc_relative_address", "pc_relative_load"}
BRANCH = {"flag_branch", "register_branch"}


def classify(row):
    families = set(json.loads(row["instruction_families"]))
    size = SIZE_ORDER[row["symbol_size_band"]]
    local = (bool(families) and not families & DEPENDENCY
             and row["direct_native_callees"] == "0"
             and row["extent_status"] == "exact_symbol_extent")
    if local and size <= 64 and not families & BRANCH:
        return TIERS[0]
    if local and size <= 256:
        return TIERS[1]
    if size <= 64:
        return TIERS[2]
    if row["route"] == "complex_manual_or_cfg_recovery":
        return TIERS[4]
    return TIERS[3]


def plan(catalog, out, chunk_size=100):
    if not 1 <= chunk_size <= 1000:
        raise ValueError("chunk size must be between 1 and 1000")
    summary = json.loads((catalog / "catalog-summary.json").read_text())
    with (catalog / "automation-inventory.tsv").open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert len(rows) == len({r["elf_va"] for r in rows}) == summary["native_text_entries"]
    defined = [r for r in rows if r["defined_symbol"] == "1"]
    assert len(defined) == summary["defined_dynamic_starts"]
    remaining = [r for r in defined if not r["machine_lift"] and not r["semantic_model"]]
    assert len(remaining) == len(defined) - summary["unique_modeled_dynamic_starts"]
    groups = collections.defaultdict(list)
    counts = collections.Counter()
    for r in remaining:
        tier = classify(r)
        unsupported = ",".join(sorted(json.loads(r["unsupported_families"]))) or "none"
        groups[(tier, unsupported, r["scope"])].append(r)
        counts[tier] += 1
    ordered = sorted(groups.items(), key=lambda kv: (
        TIERS.index(kv[0][0]), -len(kv[1]), kv[0][1:]))
    out.mkdir(parents=True, exist_ok=True)
    batches = []
    fields = ["batch_id", "priority", "unsupported_families", "scope",
              "elf_va", "name", "symbol_size_band", "extent_status", "direct_native_callees",
              "dependency_depth", "instruction_families", "unsupported_instruction_counts",
              "lifter_eligibility", "baseline_status"]
    with (out / "bulk-candidate-queue.tsv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, delimiter="\t")
        writer.writeheader()
        for (tier, unsupported, scope), members in ordered:
            members.sort(key=lambda r: (SIZE_ORDER[r["symbol_size_band"]], int(r["elf_va"], 16)))
            for i in range(0, len(members), chunk_size):
                batch_id = f"B{len(batches)+1:05d}"
                chunk = members[i:i+chunk_size]
                batches.append(dict(batch_id=batch_id, priority=tier,
                                    unsupported_families=unsupported, scope=scope,
                                    candidates=len(chunk)))
                for r in chunk:
                    writer.writerow(dict(batch_id=batch_id, priority=tier,
                        unsupported_families=unsupported, scope=scope, elf_va=r["elf_va"],
                        name=r["name"], symbol_size_band=r["symbol_size_band"],
                        extent_status=r["extent_status"], direct_native_callees=r["direct_native_callees"],
                        dependency_depth=r["dependency_depth"], instruction_families=r["instruction_families"],
                        unsupported_instruction_counts=r["unsupported_families"],
                        lifter_eligibility=r["lifter_eligibility"], baseline_status=r["baseline_status"]))
    assert sum(b["candidates"] for b in batches) == len(remaining)
    report = dict(elf_sha256=summary["elf_sha256"], defined_starts=len(defined),
                  modeled_starts=summary["unique_modeled_dynamic_starts"],
                  remaining_starts=len(remaining), chunk_size=chunk_size,
                  counts={t: counts[t] for t in TIERS}, batches=len(batches),
                  first_batches=batches[:25], coverage_credit=0,
                  caveat="Candidate ranking only. Local instruction families and extent do not prove control flow, memory safety, ABI, or equivalence.")
    (out / "bulk-plan-summary.json").write_text(json.dumps(report, indent=2)+"\n")
    with (out / "bulk-batches.tsv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["batch_id", "priority", "unsupported_families", "scope", "candidates"], delimiter="\t")
        writer.writeheader()
        writer.writerows(batches)
    return report


def self_test():
    row = dict(instruction_families='{"fp_simd_compute":1,"return":1}',
               symbol_size_band="le64", direct_native_callees="0",
               extent_status="exact_symbol_extent", route="small_instruction_extension_candidate")
    assert classify(row) == TIERS[0]
    assert classify(dict(row, instruction_families='{"flag_branch":1,"return":1}')) == TIERS[1]
    assert classify(dict(row, instruction_families='{"indirect_jump":1}')) == TIERS[2]
    assert classify(dict(row, instruction_families='{"pc_relative_load":1}')) == TIERS[2]
    assert classify(dict(row, extent_status="alias_conflict")) == TIERS[2]
    assert classify(dict(row, symbol_size_band="gt1024", route="complex_manual_or_cfg_recovery")) == TIERS[4]


if __name__ == "__main__":
    self_test()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog", required=True, type=pathlib.Path)
    p.add_argument("--out", required=True, type=pathlib.Path)
    p.add_argument("--chunk-size", type=int, default=100)
    args = p.parse_args()
    print(json.dumps(plan(args.catalog, args.out, args.chunk_size), indent=2))
