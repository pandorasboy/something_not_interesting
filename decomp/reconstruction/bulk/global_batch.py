#!/usr/bin/env python3
"""Conditional closed replay using the exact g_pApp data relocation.
Original GOT address binding, synthetic application state; no claim about
the actual runtime object layout, initialized process, or native ABI.
All other accessed image bytes must be exact readonly bytes or local PLT slots.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import sys
import local_fp as local
import aligned_batch as aligned
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"elf_data"))
from elf_image import Image
from replay import static_loads
HELPERS={
    0xb2cfa8:["b0009688","f9407508","f9400100","d65f03c0"],
    0xb330cc:["d0009648","f9407508","f9400108","f9450500","d65f03c0"],
    0xb33c90:["d0009648","f9407508","f9400108","91286100","d65f03c0"],
}
SLOT=0x1dfd0e8
PROFILES=("app_zero","app_fp","app_fields","app_scalar")
CATALOG=16407547857

def binding(image,available):
    for va,words in HELPERS.items():
        row=available[va]
        assert row["words"]==words and row["kind"]=="text" and not row["targets"]
        adrp,load=row["ops"][:2]
        assert adrp[:3]==("pcaddr",8,0) and adrp[5] and load[:3]==("load",8,8) and load[4]==64
        assert (va&~4095)+adrp[3]+load[3]==SLOT
    rels=image.reloc_by_offset[SLOT]
    assert len(rels)==1
    rel=rels[0]; sym=image.symbols[rel.symbol]
    assert rel.kind==1025 and rel.symbol==36484 and rel.addend==0 and rel.encoding=="rela"
    assert sym["name"]=="g_pApp" and sym["info"]&15==1 and sym["size"]>=8
    assert 0<sym["section"]<len(image.sections)
    target=sym["va"]
    assert image.sections[sym["section"]][2]&3==3
    assert image.segment(target,8) and image.segment(target,8)[4]&2
    assert not image.overlaps_reloc(target,8)
    return dict(slot_va=SLOT,target_va=target,relocation_type=rel.kind,symbol_index=rel.symbol,
        symbol=sym["name"],addend=rel.addend,encoding=rel.encoding,helper_vas=sorted(HELPERS))

def static_qwords(image,available,va):
    result={}
    for addr in calls.closure(va,available):
        row=available[addr]
        if row["kind"]!="text":continue
        for load in static_loads(row["ops"],addr,image,guarded_fp=True):
            if load["classification"]!="immutable_file_data":continue
            a=load["target_va"]
            for q in range(a&~7,((a+load["size"]-1)&~7)+8,8):
                data=image.immutable(q,8)
                if data is not None:result[q]=int.from_bytes(data,"little")
    return result

def payload(initial,seed,profile):
    # Exact observed app field +2568 is a pointer; +2584 is an address.
    # Everything else in these regions is an explicit fixture, never a
    # reconstructed class layout. All data is fixed before native execution.
    base=0x33000000+(seed<<32)
    app=base+0x1000
    game=base+0x20000
    words={}
    for addr,length in ((app,4096),(game,512)):
        for off in range(0,length,8):
            words[addr+off]=0
            if profile=="app_fp":
                lo=0x3f000000|((off*997+seed*13007)&0x7fffff)
                hi=0x3ff00000|((off*251+seed*1193)&0xfffff)
                words[addr+off]=(hi<<32)|lo
            elif profile=="app_fields" and off<128:
                ptr=base+0x40000+(addr-app)*8+off*0x100
                words[addr+off]=ptr
                for j in range(2):words[ptr+j*8]=0
    words[app+2568]=game
    arg_profile={"app_zero":"aligned_plain","app_fp":"aligned_normal","app_fields":"aligned_fields","app_scalar":"aligned_small"}[profile]
    aligned.initial_values(initial,seed,arg_profile)
    other=aligned.overlay(initial,seed,arg_profile)
    assert not words.keys()&other.keys()
    words.update(other)
    return app,words

def make_replay(image,record,profile,qwords):
    source=inspect.getsource(calls.native_case)
    anchor="    for address,value in got.items():\n"
    assert source.count(anchor)==1
    injected=(
        "    assert immutable_image is None and not virtual_bytes\n"
        "    app,extra=payload(initial,seed,profile)\n"
        "    slot=bias+record['slot_va'];target=bias+record['target_va']\n"
        "    assert slot!=target and not extra.keys()&{slot,target}\n"
        "    extra[slot]=target;extra[target]=app\n"
        "    virtual_bytes.update(range(slot,slot+8));virtual_bytes.update(range(target,target+8))\n"
        "    for at,value in qwords.items():\n"
        "        assert bias+at not in extra\n"
        "        extra[bias+at]=value\n"
        "    assert not any(a<b+8 and b<a+8 for a in extra for b in got)\n"
        "    if len(extra)+len(got)>2048:return None,'fixture_overlay_budget'\n"
        "    got.update(extra)\n"
        "    allowed_image={a+j for a in got for j in range(8) if any(s[0]<=a+j-bias<s[2] for s in image.loads)}\n"
        +anchor)
    source=source.replace(anchor,injected)
    anchor="    def access(uc,kind,addr,size,value,_):\n"
    assert source.count(anchor)==1
    source=source.replace(anchor,anchor+
        "        if any(addr-bias<s[2] and addr+size-bias>s[0] for s in image.loads):\n"
        "            if kind==UC_MEM_WRITE or not set(range(addr,addr+size))<=allowed_image:\n"
        "                block('unproved_global_image_access',pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind)\n"
        "                uc.emu_stop();return\n")
    scope=dict(vars(calls),payload=payload,profile=profile,image=image,record=record,qwords=qwords)
    exec(compile(source,"<exact g_pApp conditional replay>","exec"),scope)
    return scope["native_case"]

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16556
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    calls.MAX_EXTENT=4096
    calls.DEPTH=24
    available,_,_=calls.collect(data,a.leaf,a.previous)
    record=binding(image,available)
    uses={}
    for va,row in sorted(available.items(),key=lambda p:p[1]["depth"]):
        uses[va]=va in HELPERS or any(uses[t] for t in row["targets"])
    eligible=[va for va,row in available.items() if uses[va] and row["kind"]=="text" and va in native
        and native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]]
    eligible.sort(key=lambda a:(available[a]["size"],a))
    assert 1<=a.limit<=1000
    selected=eligible[:a.limit]
    a.out.mkdir()
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in selected:
            qwords=static_qwords(image,available,va)
            failures={}
            for profile in PROFILES:
                run=make_replay(image,record,profile,qwords)
                fixtures=[]
                for seed in (0,1):
                    diag={}
                    fixture,reason=run(va,available,seed,diagnostic=diag)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag};break
                    fixtures.append(fixture)
                if len(fixtures)!=2:continue
                row=available[va]
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp"
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,profile=profile,immutable_qwords=[dict(va=at,word=value) for at,value in sorted(qwords.items())],
                    helper_vas=sorted(set(calls.closure(va,available))&HELPERS.keys())))
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    (a.out/"global-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        eligible=len(eligible),considered=len(selected),lifted=len(accepted),
        max_extent=4096,depth_limit=24,execution_budget=2048,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        profile_counts=dict(collections.Counter(available[va]["bulk_fixture_profile"] for va in accepted)),
        classification="conditional_g_pApp_binding_candidate_until_compiled_replay",
        exclusions=["actual runtime global value","app class layout","whole application ABI","immutable-data coverage credit"])
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=calls.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[va] for va in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=va,native_cases_passed=2) for va in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=1000)
    generate(p.parse_args())
