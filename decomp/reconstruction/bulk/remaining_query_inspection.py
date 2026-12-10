#!/usr/bin/env python3
"""Inspect exact rejected query and geometry closures; no replay or coverage credit."""
import argparse
import hashlib
import json
import pathlib
import fde_batch as fde
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift

CATALOG=16444507121
ROOTS=(
    0xa52cc8,0xa52edc, # PRNG arithmetic
    0xfbe4e0,0xfbe538,0xfbe564,0xfbe72c, # robot command queries
    0x102ba30,0x102bb60, # particle emitter queries
    0x10c88ec, # channel lookup
    0x10ef960,0x10f011c,0x10f017c, # HUD geometry
    0x1406b54,0x14b26e0, # clock arithmetic and header length
)

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17165
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    assert all(native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"] for v in ROOTS)
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    inspection={};roots=[]
    for va in ROOTS:
        if va not in available:
            roots.append(dict(va=va,name=native[va]["name"],reason="not_in_exact_closed_graph"))
            continue
        deps=calls.closure(va,available)
        for t in deps:
            r=available[t]
            inspection[f"{t:08x}"]={k:r[k] for k in ("size","kind","aliases","words","ops","targets")}
        roots.append(dict(va=va,name=native[va]["name"],closure=sorted(deps),uses_global=bool(uses_global[va])))
    a.out.mkdir()
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    (a.out/"inspection-roots.json").write_text(json.dumps(roots,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_only=len(ROOTS),
                closed_roots=sum("closure" in r for r in roots),closure_functions=len(inspection),
                native_cases_passed=0,semantic_coverage_credit=0)
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
