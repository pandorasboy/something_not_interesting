#!/usr/bin/env python3
"""Retry exact alternative pose closures and conditional tile queries.

Only explicit synthetic state is supplied, before execution. The original
g_pApp relocation and full local GetGameLogic/GetTileMap bodies are checked.
No live application state or tree/container ABI is asserted.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import recovery_targets as rt
import pose_more_recovery as pm
import provenance_batch as prov
import global_batch as glob
import fde_batch as fde
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16440477939
POSE=(0x1090480,0x11b3408,0xde9740)
POS=(0x10ad49c,0x11a7cb0,0x11d17cc)
INDEX=(0x10adf18,0x11a8650,0x11d1dd0)
TREE=(0x10ae0a0,0x11a8a6c)
TILE=POS+INDEX+TREE
ROOTS=POSE+TILE
ORIGINAL_PAYLOAD=glob.payload
MASK=(1<<64)-1
GET_TILE_MAP=0xbe883c
GET_GAME_LOGIC=0xb330cc
UNWIND=0xa55588
SET_FLOAT=0xa573bc

def payload(initial,seed,profile):
    assert profile=="app_zero"
    app,words=ORIGINAL_PAYLOAD(initial,seed,profile)
    game=0x33020000+(seed<<32)
    world=0x33100000+(seed<<32)
    assert words[app+2568]==game and words[game+240]==0
    words[game+240]=world
    words[world+128]=11 if seed==0 else 100
    return app,words

def tile_parameters(seed):
    return ((11,-17,7,3,40,37) if seed==0 else (100,215,19,7,718,52))

def overlay(initial,seed,va,row):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    if va in POSE:
        words=pm.overlay(initial,seed,va,row)
        if va==POSE[2]:
            base=initial[0]
            words[base+7248]=0
            words[base+8760]=0
            if seed:
                linked=0x38000000+(seed<<32)
                words[base+9464]=linked
                words[linked+544]=7086<<16
        return words
    width,idx,x,y,key,result=tile_parameters(seed)
    words={}
    if va in POS:
        initial[0 if va==POS[0] else 1]=idx&MASK
        words[initial[8]]=0xfeedfacefeedface
    else:
        reg=0 if va==INDEX[0] else 1
        tile=initial[reg]
        words[tile+8]=x<<16|y<<24
        if va in TREE:
            node=0x38000000+(seed<<32)
            off=304 if va==TREE[0] else 312
            header=initial[0]+off
            words[header+8]=node
            words[node+16]=0
            words[node+24]=0
            words[node+32]=(result<<32)|key
    return words

def validate(va,seed,case):
    initial,_,_,state,root=case
    bias=root-va
    trace=state["trace"]
    executed={p-bias for p in trace}
    got=dict(state["got"])
    writes=dict(state["writes"])
    sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    observed={p for p in writes if not stack(p)}
    seeded={p+j for p in got for j in range(8)}
    immutable={p for p,_ in state["image_bytes"]}
    if any(p not in seeded and p not in immutable and not stack(p) for p in state["reads"]):
        return "unseeded_read"
    if va in TILE:
        width,idx,x,y,key,result=tile_parameters(seed)
        if not {GET_TILE_MAP,GET_GAME_LOGIC}<=executed or immutable or state["fpsr"]!=0:
            return "missing_global_path_or_unexpected_data"
        if va in POS:
            q=abs(idx)//width*(-1 if idx<0 else 1)
            rem=idx-q*width
            expected=(rem&0xffffffff).to_bytes(4,"little")+(q&0xffffffff).to_bytes(4,"little")
            out=initial[8]
            if observed!=set(range(out,out+8)) or any(writes[out+i]!=p for i,p in enumerate(expected)):
                return "position_mismatch"
        else:
            expected=(result if key==width*y+x else 0xffffffff) if va in TREE else width*y+x
            if observed or state["registers"][0]!=expected:
                return "tile_index_mismatch"
    else:
        base=initial[0] if va==POSE[2] else initial[1]
        allowed=set(range(base+7480,base+7712))
        if va==POSE[0]:
            allowed.update(range(initial[0]+24,initial[0]+32))
            if UNWIND not in executed:
                return "missing_unwind_helper"
            if any(writes.get(initial[0]+24+i)!=p for i,p in enumerate(base.to_bytes(8,"little"))):
                return "avatar_pointer_storage_mismatch"
        elif va==POSE[2]:
            allowed.update(range(base+8760,base+8764))
            if trace.count(bias+SET_FLOAT)!=2:
                return "missing_two_float_updates"
        if va!=POSE[2] and (state["registers"][0]!=1 or writes.get(base+7612)!=4):
            return "render_status_or_control_mismatch"
        if not observed<=allowed:
            return "write_outside_bounded_pose_fields"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17149
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    prior={int(r["elf_va"],16):r for r in local.read_tsv(a.provenance/"rejected-candidates.tsv")}
    assert set(ROOTS)<=prior.keys() and len(set(ROOTS))==11
    assert {int(r["elf_va"],16) for r in local.read_tsv(a.inspection/"rejected-candidates.tsv")}==set(POSE)
    assert set(json.loads((a.inspection/"inspection-only-roots.json").read_text()))==set(TILE)
    checked=json.loads((a.inspection/"target-inspection.json").read_text())
    for va in ROOTS:
        assert native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    record=glob.binding(image,available)
    for va in ROOTS:
        assert va in available and bool(uses_global[va])==(va in TILE)
        for t in calls.closure(va,available):
            r=available[t]
            assert r["kind"] in ("text","plt")
            e=checked[f"{t:08x}"]
            for k in ("size","kind","words","targets","aliases"):
                assert r[k]==e[k]
            assert [list(o) for o in r["ops"]]==e["ops"]
    a.out.mkdir()
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    old=prov.overlay
    old_source=inspect.getsource
    inspect.getsource=rt.instrumented_source
    glob.payload=payload
    accepted=[];rejected=[];evidence=[]
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                row=available[va]
                profile="tile_world_chain" if va in TILE else "pose_alternative"
                def fixture_overlay(initial,seed,p):
                    assert p==profile
                    return overlay(initial,seed,va,row)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,reason,diag,restarts=prov.discover(image,record if va in TILE else None,profile,va,available,seed)
                    if reason is None:reason=validate(va,seed,case)
                    if reason:
                        failure=dict(seed=seed,reason=reason,diagnostic=diag,discovery_restarts=restarts)
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"]),trace_steps=len(case[3]["trace"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason=failure["reason"],diagnostic=json.dumps(failure,sort_keys=True)))
                    continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if va in TILE else ""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay=old
        glob.payload=ORIGINAL_PAYLOAD
        inspect.getsource=old_source
    assert len(accepted)+len(rejected)==len(ROOTS)
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reason","diagnostic"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_inspection_artifact=16442700642,source_rejection_artifact=16410486587,
        considered=len(ROOTS),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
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
    for arg in ("elf","catalog","leaf","previous","provenance","inspection","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
