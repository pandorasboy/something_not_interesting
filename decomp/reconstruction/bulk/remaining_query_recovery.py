#!/usr/bin/env python3
"""Exact isolated query fixtures for item metadata, emitter lookup, and geometry.

Only pre-execution synthetic application fields and exact original immutable
bytes are admitted. No production game state, networking or object ABI claim.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import global_batch as glob
import provenance_batch as prov
import fde_batch as fde
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16443898635
INSPECTION=16443814116
COMMAND=(0xfbe4e0,0xfbe538,0xfbe564,0xfbe72c)
EMITTER=(0x102ba30,0x102bb60)
HUD=0x10ef960
CLOCK=0x1406b54
GLOBAL=COMMAND+EMITTER+(HUD,)
ROOTS=GLOBAL+(CLOCK,)
ORIGINAL_PAYLOAD=glob.payload

def bits(v):return int.from_bytes(struct.pack("<f",v),"little")
def f32(v):return struct.unpack("<f",struct.pack("<f",v))[0]
def base(seed):return 0x33000000+(seed<<32)

def payload(initial,seed,profile):
    app,words=ORIGINAL_PAYLOAD(initial,seed,profile)
    # Original helpers use +2584 for the item manager and +2568 for
    # game logic. The item manager's begin/end are +8/+16.
    b=base(seed)
    items=b+0x200000
    words[app+2592]=items
    words[app+2600]=items+3*1136
    for i,flags,duration in ((1,2,16),(2,16,32)):
        words[items+i*1136+64]=flags<<32
        words[items+i*1136+192]=duration<<32
    game=b+0x20000
    renderer=b+0x300000
    world=b+0x100000
    words[game+248]=renderer
    words[game+240]=world
    words[renderer+280]=b+0x500000
    words[world+144]=b+0x600000
    return app,words

def overlay(initial,seed,va):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    b=base(seed);words={}
    if va in COMMAND[:3]:
        initial[0]=1+seed
    elif va==COMMAND[3]:
        entries=b+0x700000
        words[initial[0]]=entries
        words[initial[0]+8]=entries+8*(1+seed)
        words[initial[0]+24]=0x12345678
        for i in range(1+seed):
            record=b+0x710000+i*16
            words[entries+8*i]=record
            words[record]=(i+1)<<32
    elif va in EMITTER:
        avatar=b+0x400000;ids=b+0x410000;emitters=b+0x500000
        words[initial[0]+24]=avatar
        words[avatar+9632]=ids
        words[avatar+9640]=ids+8
        words[ids]=1|(2<<32)
        words[emitters+648]=0
        words[emitters+1296]=seed<<32
        if va==EMITTER[1]:initial[1]=seed
    elif va==HUD:
        index=seed
        words[initial[0]+16]=index
        tile=b+0x600000+152*index
        x,y=(3,7) if seed==0 else (19,23)
        words[tile+8]=(x<<16)|(y<<24)
        words[initial[8]]=0xfeedfacefeedface
    elif va==CLOCK:
        initial[0]=1000 if seed==0 else 2500
    else:raise ValueError(hex(va))
    return words

def immutable_float(image,at):
    raw=image.immutable(at,4)
    assert raw is not None and not image.overlaps_reloc(at,4)
    return struct.unpack("<f",raw)[0]

def validate(va,seed,case,image):
    initial,_,_,state,root=case
    bias=root-va;sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    got=dict(state["got"]);writes=dict(state["writes"])
    seeded={a+j for a in got for j in range(8)}
    immutable=dict(state["image_bytes"])
    if any(p not in seeded and p not in immutable and not stack(p) for p in state["reads"]):return "unseeded_read"
    if state["fpsr"] not in (0,16):return "unexpected_fpsr"
    expected={};result=None
    if va==COMMAND[0]:result=1 if seed==0 else 3
    elif va==COMMAND[1]:result=16 if seed==0 else 32
    elif va==COMMAND[2]:
        at=(0xfbe584&~4095)+8540160+2768
        value=immutable_float(image,at)
        if set(immutable)!=set(range(bias+at,bias+at+4)):return "velocity_literal_mismatch"
        if state["vectors"][0]&0xffffffff!=bits(f32(value/(16 if seed==0 else 32))):return "velocity_mismatch"
    elif va==COMMAND[3]:
        expected={initial[0]+24+i:b for i,b in enumerate((16 if seed==0 else 48).to_bytes(4,"little"))}
    elif va==EMITTER[0]:result=seed
    elif va==EMITTER[1]:result=base(seed)+0x500000+648*(1+seed)
    elif va==HUD:
        at=(0xb6f4f8&~4095)+13058048+2768
        scale=immutable_float(image,at)
        if set(immutable)!=set(range(bias+at,bias+at+4)):return "tile_literal_mismatch"
        x,y=(3,7) if seed==0 else (19,23)
        packed=struct.pack("<ff",f32(f32(x*scale)+16.),f32(f32(y*scale)+16.))
        expected={initial[8]+i:b for i,b in enumerate(packed)}
    elif va==CLOCK:
        at=0x1406b68+36
        scale=immutable_float(image,at)
        if set(immutable)!=set(range(bias+at,bias+at+4)):return "clock_literal_mismatch"
        result=int(f32(f32(initial[0])*scale))
        if result!=(1 if seed==0 else 2):return "clock_literal_domain_mismatch"
    if va not in (COMMAND[2],HUD,CLOCK) and immutable:return "unexpected_image_data"
    if result is not None and state["registers"][0]!=result:return f"return_mismatch:{state['registers'][0]:x}:{result:x}"
    if {p:v for p,v in writes.items() if not stack(p)}!=expected:return "nonstack_output_mismatch"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17178
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    checked=json.loads((a.inspection/"target-inspection.json").read_text())
    assert hashlib.sha256((a.inspection/"target-inspection.json").read_bytes()).hexdigest()=="75632fd8b231c4b95d01713ae4981d772cf22e53844e6dd9da1cef4f517670c7"
    for va in ROOTS:assert native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    record=glob.binding(image,available)
    for va in ROOTS:
        assert bool(uses_global[va])==(va in GLOBAL)
        for t in calls.closure(va,available):
            r=available[t];e=checked[f"{t:08x}"]
            assert r["kind"] in ("text","plt")
            for k in ("size","kind","aliases","words","targets"):assert r[k]==e[k]
            assert [list(o) for o in r["ops"]]==e["ops"]
    a.out.mkdir()
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    old=prov.overlay
    glob.payload=payload
    accepted=[];rejected=[];evidence=[]
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                profile="remaining_query_fields" if va in GLOBAL else "clock_millis"
                def fixture_overlay(initial,seed,p):
                    assert p==profile
                    return overlay(initial,seed,va)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,why,diag,restarts=prov.discover(image,record if va in GLOBAL else None,profile,va,available,seed)
                    if why is None:why=validate(va,seed,case,image)
                    if why:
                        failure=dict(seed=seed,reason=why,diagnostic=diag)
                        if case is not None:
                            failure["trace"]=[hex(p-(case[4]-va)) for p in case[3]["trace"]]
                            failure["x0"]=hex(case[3]["registers"][0])
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,trace_steps=len(case[3]["trace"]),read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",reason=failure["reason"],diagnostic=json.dumps(failure)));continue
                row=available[va];row["bulk_fixture_profile"]=profile;row["conditional_global_binding"]="g_pApp" if va in GLOBAL else ""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay=old;glob.payload=ORIGINAL_PAYLOAD
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","reason","diagnostic"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_inspection_artifact=INSPECTION,
        considered=len(ROOTS),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0)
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
    for k in ("elf","catalog","leaf","previous","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
