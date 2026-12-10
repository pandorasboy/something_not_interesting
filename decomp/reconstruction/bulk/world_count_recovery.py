#!/usr/bin/env python3
"""Single rejected world-count root; exact conditional branch retry.

Pinned inspection supplies root/helper instruction evidence. Original code
runs unchanged; all non-stack accesses must be explicitly seeded or exact
immutable bytes, and observable return values must match the bounded model.
"""
import argparse
import hashlib
import inspect
import json
import pathlib
import csv
import struct
import fde_batch as fde
import provenance_batch as prov
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16445300742
SCROLL=(0xa38b78,0xaf80f8,0xaf8d38,0xaf8d74)
TIMER=0xa38cd4
LOG=0xb1f748
PARTICLES=0xb2cea4
WORLD=0xb87964
ROOTS=(WORLD,)
def bits(x):return int.from_bytes(struct.pack("<f",x),"little")
def pair(x,y):return bits(x)|(bits(y)<<32)
def vector_input(seed):return bits(2. if seed==0 else 4.)

def instrument(fn):
    source=inspect_source(fn)
    if fn is not calls.native_case:return source
    anchor="    vids=[getattr(ac,f\"UC_ARM64_REG_Q{i}\") for i in range(32)]\n"
    assert source.count(anchor)==1
    return source.replace(anchor,"    if va in (0xa38b78,0xaf8d38):vectors[0]=0x40000000 if seed==0 else 0x40800000\n"+anchor)
inspect_source=inspect.getsource

def overlay(initial,seed,va):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    base=0x39000000+(seed<<32)
    obj=initial[0];words={}
    def put(a,x):
        assert a%8==0 and a not in words
        words[a]=x
    if va in SCROLL:
        sprite,extent=base+0x1000,base+0x2000
        put(obj+256,sprite)
        put(sprite+88,pair(2. if seed==0 else 1.,3. if seed==0 else 2.))
        if va in (SCROLL[0],SCROLL[2]):
            put(obj+184,extent);put(extent,pair(6. if seed==0 else 32.,8. if seed==0 else 40.))
    elif va==TIMER:
        block=base+0x1000;nodes=base+0x3000
        start=seed;count=2+seed
        for off,val in ((64,block+4*start),(72,block),(80,block+512),(88,nodes),
                        (96,block+4*(start+count)),(104,block),(112,block+512),(120,nodes)):
            put(obj+off,val)
        put(nodes,block)
        put(block,pair(1.,2.));put(block+8,pair(3.,4.))
    elif va==LOG:
        log=base+0x1000;block=base+0x2000;nodes=base+0x4000
        count=2+3*seed
        put(obj+256,log)
        for off,val in ((56,block+8),(64,block),(72,block+512),(80,nodes),
                        (88,block+8*(1+count)),(96,block),(104,block+512),(112,nodes)):
            put(log+off,val)
    elif va==PARTICLES:
        sentinel=obj+8
        if seed==0:put(sentinel,sentinel)
        else:
            manager_nodes=[base+0x1000,base+0x2000]
            put(sentinel,manager_nodes[0])
            for i,n in enumerate(manager_nodes):
                effect=base+0x4000+i*0x2000
                put(n,manager_nodes[i+1] if i==0 else sentinel);put(n+16,effect)
                s=effect+200
                particles=[base+0x10000+i*0x10000+j*0x1000 for j in range(i+2)]
                put(s,particles[0])
                for j,p in enumerate(particles):put(p,particles[j+1] if j+1<len(particles) else s)
    elif va==WORLD:
        sentinel=obj+16
        initial[2]=42
        initial[3]=0
        nodes=[base+0x1000+i*0x1000 for i in range(4)]
        put(sentinel,nodes[0])
        put(initial[1],pair(0.,0.));put(initial[1]+8,pair(32.,32.))
        # B.NE at +0x70 goes directly to the increment. Only a
        # matching item tests quantity + W3 against 201.
        # All positions are top-left; the native body adds 8 to both.
        specs=((4.,4.,42,200+seed),(8.,8.,43,0),(40.,4.,43,255),(4.,4.,42,199))
        for i,(n,(x,y,item,qty)) in enumerate(zip(nodes,specs)):
            put(n,nodes[i+1] if i<3 else sentinel)
            put(n+24,pair(x,y));put(n+32,item|(qty<<16))
    else:raise ValueError(hex(va))
    return words

def expected(va,seed):
    if va==SCROLL[0]:return bits(4. if seed==0 else 8.)
    if va==SCROLL[1]:return bits(4. if seed==0 else 2.)
    if va==SCROLL[2]:return bits(6. if seed==0 else 10.)
    if va==SCROLL[3]:return bits(6. if seed==0 else 4.)
    if va==TIMER:return bits(3. if seed==0 else 9.)
    if va==LOG:return bits(2. if seed==0 else 5.)
    if va==PARTICLES:return 5*seed
    if va==WORLD:return 1+seed
    raise ValueError(hex(va))

def validate(va,seed,case):
    initial,_,vectors,state,root=case
    sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    seeded={a+j for a,_ in state["got"] for j in range(8)}
    if state["image_bytes"]:return "unexpected_image_data"
    if any(p not in seeded and not stack(p) for p in state["reads"]):return "unseeded_read"
    if any(not stack(p) for p,_ in state["writes"]):return "nonstack_write"
    if va in (SCROLL[0],SCROLL[2]) and vectors[0]!=vector_input(seed):return "wrong_fp_input"
    result=(state["vectors"][0] if va in SCROLL+(TIMER,LOG) else state["registers"][0])&0xffffffff
    if result!=expected(va,seed):return f"return_mismatch:{result:x}:{expected(va,seed):x}"
    if state["fpsr"] not in (0,16):return "unexpected_fpsr"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17163
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    checked=json.loads((a.inspection/"target-inspection.json").read_text())
    assert hashlib.sha256((a.inspection/"target-inspection.json").read_bytes()).hexdigest()=="71fd80da82cb02d8267cd0813169411c09fd27652b5b099e7d169fb351140efa"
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
    image=Image(data)
    accepted=[];rejected=[];evidence=[]
    old=prov.overlay
    inspect.getsource=instrument
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                def fixture_overlay(initial,seed,profile):
                    assert profile=="world_count_predicate"
                    return overlay(initial,seed,va)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,why,diag,restarts=prov.discover(image,None,"world_count_predicate",va,available,seed)
                    if why is None:why=validate(va,seed,case)
                    if why:
                        failure=dict(seed=seed,reason=why,diagnostic=diag)
                        if case is not None and va==WORLD:
                            failure["trace"]=[hex(p-(case[4]-va)) for p in case[3]["trace"]]
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,trace_steps=len(case[3]["trace"]),read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",reason=failure["reason"],diagnostic=json.dumps(failure)));continue
                row=available[va];row["bulk_fixture_profile"]="world_count_predicate";row["conditional_global_binding"]=""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile="world_count_predicate",seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:prov.overlay=old;inspect.getsource=inspect_source
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","reason","diagnostic"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_inspection_artifact=16444606147,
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
