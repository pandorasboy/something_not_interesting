#!/usr/bin/env python3
"""Conditional display-layout native replay with exact object relocations.

Only statically selected, exact data-object relocations and explicitly
seeded fields are admitted. This is isolated offline synthetic data, not
actual runtime configuration, a memory patch, or an asserted class ABI.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import fde_batch as fde
import provenance_batch as prov
import global_batch as glob
import object_batch as obj
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16445300742
ROOTS=(0xbf313c,0xd0be64,0xd25d48,0xd270f8,0xc13208,0xd2b2f4)
GUI_SLOT=0x1dfd120
FIELDS={0xbf313c:(16,20),0xd0be64:(132,136),0xd25d48:(72,),0xd270f8:(44,68),0xc13208:(160,),0xd2b2f4:(364,)}
SCREEN_Y={0xd25d48,0xd270f8,0xc13208,0xd2b2f4}
SCREEN_X={0xc13208,0xd2b2f4}
APP={0xc13208,0xd2b2f4}
ORIGINAL_PAYLOAD=glob.payload
ORIGINAL_SOURCE=inspect.getsource

def bits(x):return int.from_bytes(struct.pack("<f",x),"little")
def pair(x,y):return bits(x)|(bits(y)<<32)

def object_binding(image,slot):
    assert slot%8==0 and image.file_bytes(slot,8) is not None
    rels=image.reloc_by_offset[slot]
    assert len(rels)==1
    r=rels[0];sym=image.symbols[r.symbol]
    assert r.kind==1025 and r.addend==0 and r.symbol and sym["info"]&15==1
    va,size=sym["va"],sym["size"]
    assert 0<sym["section"]<len(image.sections) and size>0
    seg=image.segment(va,size)
    assert seg and seg[4]&2 and image.sections[sym["section"]][2]&3==3
    return dict(slot_va=slot,target_va=va,size=size,symbol=sym["name"],symbol_index=r.symbol,
                relocation_type=r.kind,addend=r.addend,encoding=r.encoding)

def records(image):
    gui=object_binding(image,GUI_SLOT)
    assert gui["size"]>=368 and gui["target_va"]%8==0
    result={"gui":gui}
    for r in obj.objects(image).values():
        if r["symbol"] in ("g_screenSizeX","g_screenSizeY"):
            key="x" if r["symbol"]=="g_screenSizeX" else "y"
            result[key]=object_binding(image,r["slot_va"])
            assert result[key]["size"]==4
    assert set(result)=={"gui","x","y"}
    return result

def config(va,seed):
    if va==ROOTS[0]:return {16:5. if not seed else 8.,20:10. if not seed else 8.}
    if va==ROOTS[1]:return {132:80. if not seed else 100.,136:-10. if not seed else 0.}
    if va==ROOTS[2]:return {72:40. if not seed else 60.}
    if va==ROOTS[3]:return {44:20. if not seed else 32.,68:10. if not seed else 16.}
    if va==ROOTS[4]:return {160:12. if not seed else 18.}
    if va==ROOTS[5]:return {364:5. if not seed else 9.}
    raise ValueError(hex(va))

def payload(initial,seed,profile):
    app,words=ORIGINAL_PAYLOAD(initial,seed,profile)
    # Exact App left/right UI offset helper reads two adjacent signed words.
    words[app+4136]=(3+seed)<<32
    words[app+4144]=5+seed
    return app,words

def overlay(initial,seed,va,bindings):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    bias=lift.CODE_BIAS+(seed<<32)
    words={}
    gui=bindings["gui"];target=bias+gui["target_va"]
    words[bias+gui["slot_va"]]=target
    for off,value in config(va,seed).items():
        at=target+off;base=at&~7
        words[base]=words.get(base,0)|(bits(value)<<((at-base)*8))
    for key,needed,value in (("x",SCREEN_X,640 if not seed else 1280),("y",SCREEN_Y,480 if not seed else 720)):
        if va not in needed:continue
        r=bindings[key];t=bias+r["target_va"];base=t&~7
        assert bias+r["slot_va"] not in words
        words[bias+r["slot_va"]]=t
        words[base]=words.get(base,0)|(value<<((t-base)*8))
    if va==ROOTS[1]:
        words[initial[0]]=pair(13.,-20. if not seed else 120.)
    elif va==ROOTS[2]:
        words[initial[0]]=pair(13.,100. if not seed else 200.)
        words[initial[1]]=pair(17.,500. if not seed else 300.)
    elif va==ROOTS[3]:
        words[initial[0]]=pair(13.,455. if not seed else 690.)
    elif va==ROOTS[5]:
        words[initial[0]]=pair(13.,17.)
    return words

def instrument(fn):
    source=ORIGINAL_SOURCE(fn)
    if fn is not calls.native_case:return source
    anchor="    vids=[getattr(ac,f\"UC_ARM64_REG_Q{i}\") for i in range(32)]\n"
    assert source.count(anchor)==1
    return source.replace(anchor,"    if va==0xbf313c:vectors[0]=0x42c80000 if seed==0 else 0x43200000\n"+anchor)

def validate(va,seed,case,bindings):
    initial,_,vectors,state,root=case
    bias=root-va
    got=dict(state["got"]);writes=dict(state["writes"]);reads=set(state["reads"])
    sp=initial[32];stack=lambda p:sp-0x10000<=p<sp
    seeded={a+j for a in got for j in range(8)}
    immutable={p for p,_ in state["image_bytes"]}
    if any(p not in seeded and p not in immutable and not stack(p) for p in reads):return "unseeded_read"
    gui=bindings["gui"];target=bias+gui["target_va"];slot=bias+gui["slot_va"]
    if not set(range(slot,slot+8))<=reads:return "unobserved_gui_relocation"
    used=set()
    for off in FIELDS[va]:
        span=set(range(target+off,target+off+4))
        if span<=reads:used.add(off)
        elif span&reads:return "partial_gui_read"
    if used!=set(FIELDS[va]):return "unobserved_gui_field"
    if any(p in reads for p in range(target,target+gui["size"]) if p not in {target+off+j for off in FIELDS[va] for j in range(4)}):return "unproved_gui_field"
    for key,needed in (("x",SCREEN_X),("y",SCREEN_Y)):
        if va in needed:
            r=bindings[key];t=bias+r["target_va"];s=bias+r["slot_va"]
            if not (set(range(s,s+8))|set(range(t,t+4)))<=reads:return "unobserved_screen_binding"
    observed={p for p in writes if not stack(p)}
    expected={}
    if va==ROOTS[0]:
        if vectors[0]!=bits(100. if not seed else 160.) or state["registers"][0]!=(6 if not seed else 9):return "gui_row_count_mismatch"
    elif va==ROOTS[1]:expected={initial[0]+4:bits(-10. if not seed else 100.)}
    elif va==ROOTS[2] and seed:expected={initial[1]+4:bits(460.)}
    elif va==ROOTS[3]:expected={initial[0]+4:bits(460. if not seed else 688.)}
    elif va==ROOTS[5]:
        if observed!=set(range(initial[0],initial[0]+8)):return "inventory_output_write_set_mismatch"
        for off in (0,4):
            value=int.from_bytes(bytes(writes[initial[0]+off+j] for j in range(4)),"little")
            if (value>>23)&255==255:return "nonfinite_inventory_result"
        return None
    elif va==ROOTS[4]:
        value=state["vectors"][0]&0xffffffff
        if (value>>23)&255==255:return "nonfinite_menu_result"
    wanted={a+j:b for a,value in expected.items() for j,b in enumerate(value.to_bytes(4,"little"))}
    if observed!=wanted.keys() or any(writes[a]!=b for a,b in wanted.items()):return "display_write_mismatch"
    if state["fpsr"] not in (0,16):return "unexpected_fpsr"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);bindings=records(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17163
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    checked=json.loads((a.inspection/"target-inspection.json").read_text())
    assert hashlib.sha256((a.inspection/"target-inspection.json").read_bytes()).hexdigest()=="71fd80da82cb02d8267cd0813169411c09fd27652b5b099e7d169fb351140efa"
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    global_record=glob.binding(image,available)
    for va in ROOTS:
        assert native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]
        assert bool(uses_global[va])==(va in APP)
        for off in FIELDS[va]:
            at=bindings["gui"]["target_va"]+off
            assert not image.overlaps_reloc(at,4)
        for t in calls.closure(va,available):
            r=available[t];e=checked[f"{t:08x}"]
            assert r["kind"] in ("text","plt")
            for k in ("size","kind","aliases","words","targets"):assert r[k]==e[k]
            assert [list(o) for o in r["ops"]]==e["ops"]
    a.out.mkdir()
    (a.out/"display-bindings.json").write_text(json.dumps(bindings,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(global_record,indent=2)+"\n")
    print("Exact conditional display bindings:",json.dumps(bindings),flush=True)
    accepted=[];rejected=[];evidence=[]
    old=prov.overlay
    inspect.getsource=instrument;glob.payload=payload
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in ROOTS:
                def fixture_overlay(initial,seed,profile):
                    assert profile=="display_object_fields"
                    return overlay(initial,seed,va,bindings)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,why,diag,restarts=prov.discover(image,global_record if va in APP else None,"display_object_fields",va,available,seed)
                    if why is None:why=validate(va,seed,case,bindings)
                    if why:
                        failure=dict(seed=seed,reason=why,diagnostic=diag)
                        if case is not None:
                            initial,_,_,state,root=case
                            failure["trace"]=[hex(p-(root-va)) for p in state["trace"]]
                            failure["nonstack_writes"]=[(hex(p),v) for p,v in state["writes"] if not initial[32]-0x10000<=p<initial[32]]
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,trace_steps=len(case[3]["trace"]),read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",reason=failure["reason"],diagnostic=json.dumps(failure)));continue
                row=available[va];row["bulk_fixture_profile"]="display_object_fields";row["conditional_global_binding"]="g_pApp" if va in APP else ""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile="display_object_fields",seeds=seeds,fde_dependencies=[],object_fields=list(FIELDS[va])))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:prov.overlay=old;inspect.getsource=ORIGINAL_SOURCE;glob.payload=ORIGINAL_PAYLOAD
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
