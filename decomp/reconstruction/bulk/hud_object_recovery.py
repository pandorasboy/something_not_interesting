#!/usr/bin/env python3
"""Isolated HUD query fixtures with exact writable-object relocation provenance."""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import fde_batch as fde
import provenance_batch as prov
import display_object_recovery as dr
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16445392996
ROOTS=(0x10f011c,0x10f017c)
INVENTORY_SLOT=0x1dfe300
GUI_SLOT=0x1dfd120

def bits(v):return int.from_bytes(struct.pack("<f",v),"little")
def pair(x,y):return bits(x)|(bits(y)<<32)
def records(image):
    pointer=dr.object_binding(image,INVENTORY_SLOT)
    gui=dr.object_binding(image,GUI_SLOT)
    assert pointer["size"]==8 and pointer["target_va"]%8==0 and not image.overlaps_reloc(pointer["target_va"],8)
    assert gui["symbol"]=="g_inventoryInfo" and gui["size"]==376 and not image.overlaps_reloc(gui["target_va"]+20,4)
    return dict(pointer=pointer,gui=gui)

def overlay(initial,seed,va,bindings):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    bias=lift.CODE_BIAS+(seed<<32)
    base=0x39000000+(seed<<32)
    inv=base+0x1000
    p=bindings["pointer"];target=bias+p["target_va"]
    words={bias+p["slot_va"]:target,target:inv}
    if va==ROOTS[0]:
        items=base+0x2000
        words[initial[0]+16]=42
        words[inv+176]=items
        words[inv+184]=items+24
        # Two 12-byte records. Second ID is at byte +12.
        words[items]=17
        words[items+8]=(42 if seed else 41)<<32
        words[items+16]=0
    else:
        g=bindings["gui"];at=bias+g["target_va"]
        words[bias+g["slot_va"]]=at
        words[at+16]=bits(20. if seed==0 else 32.)<<32
        words[initial[1]]=pair(2. if seed==0 else -3.,4. if seed==0 else 5.)
        words[initial[8]]=0xfeedfacefeedface
    return words

def validate(va,seed,case,bindings):
    initial,_,_,state,root=case
    bias=root-va;sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    got=dict(state["got"]);writes=dict(state["writes"]);reads=set(state["reads"])
    seeded={a+j for a in got for j in range(8)}
    if state["image_bytes"] or any(p not in seeded and not stack(p) for p in reads):return "unproved_read"
    required=set()
    p=bindings["pointer"]
    required.update(range(bias+p["slot_va"],bias+p["slot_va"]+8))
    required.update(range(bias+p["target_va"],bias+p["target_va"]+8))
    expected={}
    if va==ROOTS[0]:
        if state["registers"][0]!=seed:return "membership_mismatch"
    else:
        g=bindings["gui"]
        required.update(range(bias+g["slot_va"],bias+g["slot_va"]+8))
        required.update(range(bias+g["target_va"]+20,bias+g["target_va"]+24))
        packed=struct.pack("<ff",20.,40.) if seed==0 else struct.pack("<ff",-48.,80.)
        expected={initial[8]+i:b for i,b in enumerate(packed)}
    if not required<=reads:return "unobserved_object_binding"
    if {p:v for p,v in writes.items() if not stack(p)}!=expected:return "nonstack_output_mismatch"
    if state["fpsr"]!=0:return "unexpected_fpsr"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17179
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    checked=json.loads((a.inspection/"target-inspection.json").read_text())
    assert hashlib.sha256((a.inspection/"target-inspection.json").read_bytes()).hexdigest()=="75632fd8b231c4b95d01713ae4981d772cf22e53844e6dd9da1cef4f517670c7"
    for v in ROOTS:assert native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"]
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    for v in ROOTS:
        assert not uses_global[v]
        for t in calls.closure(v,available):
            r=available[t];e=checked[f"{t:08x}"]
            assert r["kind"] in ("text","plt")
            for k in ("size","kind","aliases","words","targets"):assert r[k]==e[k]
            assert [list(o) for o in r["ops"]]==e["ops"]
    a.out.mkdir()
    image=Image(data);bindings=records(image)
    (a.out/"hud-bindings.json").write_text(json.dumps(bindings,indent=2)+"\n")
    accepted=[];rejected=[];evidence=[]
    old=prov.overlay
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                def fixture_overlay(initial,seed,profile):
                    assert profile=="hud_object_fields"
                    return overlay(initial,seed,va,bindings)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,why,diag,restarts=prov.discover(image,None,"hud_object_fields",va,available,seed)
                    if why is None:why=validate(va,seed,case,bindings)
                    if why:
                        failure=dict(seed=seed,reason=why,diagnostic=diag)
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,trace_steps=len(case[3]["trace"]),read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",reason=failure["reason"],diagnostic=json.dumps(failure)));continue
                row=available[va];row["bulk_fixture_profile"]="hud_object_fields";row["conditional_global_binding"]=""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile="hud_object_fields",seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:prov.overlay=old
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","reason","diagnostic"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_inspection_artifact=16443814116,
        considered=len(ROOTS),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0)
    if accepted:
        report["closure_functions"]=prov.write_cpp(a.out,available,sorted(accepted))
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in sorted(accepted)],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in sorted(accepted)])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
    print("accepted:"," ".join(hex(v) for v in accepted),flush=True)
    for r in rejected:print("rejected",r["elf_va"],r["reason"],flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
