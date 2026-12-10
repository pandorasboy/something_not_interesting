#!/usr/bin/env python3
"""Guarded pose fixture recovery and exact tile-coordinate inspection.

All native instructions, branches, image reads, FP guards and comparison
criteria use the existing hash-gated replay. Explicit finite fixture inputs
are a hypothesis, not live avatar state. Tile methods are inspection-only
until their pointer layout and domains are proved.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib

import recovery_targets as rt
import provenance_batch as prov
import fde_batch as fde
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16440645480
RENDER=(0x1090480,0x11b3408,0x11c92f0,0x11dd0f8)
AVATAR=(0xde9740,0xdeab08)
ROOTS=RENDER+AVATAR
TILE=(0x10ad49c,0x10adf18,0x10ae0a0,0x11a7cb0,0x11a8650,0x11a8a6c,0x11d17cc,0x11d1dd0)

def overlay(initial,seed,va,row):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    # Reuse previously verified bounded angle field storage, with the correct
    # root-specific calling convention. Never seed arbitrary background pages.
    return rt.punch(initial,seed,rt.PUNCH[0] if va in RENDER else rt.PUNCH[5],row)

def validate(va,seed,case):
    initial,_,_,state,root=case
    bias=root-va
    if rt.ANGLE not in {p-bias for p in state["trace"]}:
        return "no_observed_exact_angle_helper"
    why=rt.check_fixture(va,seed,case)
    if why:return why
    sp=initial[32]
    base=initial[1] if va in RENDER else initial[0]
    allowed=set(range(base+7480,base+7712))
    if va in RENDER:allowed.update(range(initial[0]+24,initial[0]+32))
    if any(p not in allowed and not sp-0x10000<=p<sp for p,_ in state["writes"]):
        return "write_outside_explicit_pose_fields"
    if va in RENDER and state["registers"][0] not in (0,1):
        return "unexpected_render_status"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17125 and summary["semantic_models"]==4956
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    prior={int(r["elf_va"],16):r for r in local.read_tsv(a.provenance/"rejected-candidates.tsv")}
    assert set(ROOTS+TILE)<=set(prior)
    for va in ROOTS+TILE:
        assert native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    a.out.mkdir()
    inspection={}
    for va in ROOTS+TILE:
        if va not in available:
            inspection[f"{va:08x}"]={"reason":"not_in_exact_closed_graph"}
            continue
        for t in calls.closure(va,available):
            r=available[t]
            inspection[f"{t:08x}"]={k:r[k] for k in ("size","kind","aliases","words","ops","targets")}
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    (a.out/"inspection-only-roots.json").write_text(json.dumps(list(TILE))+"\n")
    accepted=[];rejected=[];evidence=[]
    old=prov.overlay;old_source=inspect.getsource
    inspect.getsource=rt.instrumented_source
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                n=native[va]
                if va not in available or uses_global[va]:
                    rejected.append(dict(elf_va=f"{va:08x}",name=n["name"],reason="not_in_unguarded_global_free_graph",diagnostic="{}"))
                    continue
                row=available[va]
                deps=calls.closure(va,available)
                if any(available[t]["kind"] not in ("text","plt") for t in deps) or rt.ANGLE not in deps:
                    rejected.append(dict(elf_va=f"{va:08x}",name=n["name"],reason="not_exact_angle_closure",diagnostic="{}"))
                    continue
                profile="pose_more"
                def fixture_overlay(initial,seed,p):
                    assert p==profile
                    return overlay(initial,seed,va,row)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,reason,diag,restarts=prov.discover(image,None,profile,va,available,seed)
                    if reason is None:
                        reason=validate(va,seed,case)
                    if reason:
                        failure=dict(seed=seed,reason=reason,diagnostic=diag,discovery_restarts=restarts)
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"]),
                        trace_steps=len(case[3]["trace"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",name=n["name"],reason=failure["reason"],diagnostic=json.dumps(failure,sort_keys=True)))
                    continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]=""
                for seed,case in enumerate(cases):
                    calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay=old
        inspect.getsource=old_source
    assert len(accepted)+len(rejected)==len(ROOTS)
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reason","diagnostic"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_rejection_artifact=16410486587,
        considered=len(ROOTS),inspection_only=len(TILE),lifted=len(accepted),
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        classification="pending_catalog_exact_native_and_compiled_replay")
    if accepted:
        accepted.sort()
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
    print("accepted:"," ".join(hex(v) for v in accepted),flush=True)
    for r in rejected:print("rejected",r["elf_va"],r["reason"],flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","provenance","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
