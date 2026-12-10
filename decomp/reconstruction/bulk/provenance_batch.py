#!/usr/bin/env python3
"""Expanded bounded closure replay with exact image-read provenance.

New synthetic fixtures target observed avatar fields and correlated iterator
storage. No inferred class ABI, runtime state, concurrency or imported
implementation is asserted. All executed image reads must be either exact
immutable bytes, explicitly locally bound PLT slots, or the pinned g_pApp
binding. Discovery of immutable bytes restarts the original native body; the
compiled fixture contains only actually observed original file bytes.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import sys
import aligned_batch as aligned
import extended_batch as ext
import global_batch as glob
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16408536186
MAX_EXTENT=8192
DEPTH=32
BUDGET=8192
NEW=("avatar_inline","avatar_linked","deque_index","deque_pair","wide_zero")
OLD=("aligned_plain","aligned_normal","aligned_fields","aligned_terminal",
     "aligned_nested","aligned_ranges","aligned_small","aligned_scalar")
PREFERRED={"Tile","TileExtra","WorldTileMap","WorldRenderer","GameLogicComponent","BaseApp",
           "AudioManagerAndroid","Variant","CL_Vec2","CL_Mat3","CL_Mat4","AvatarRenderData","NetAvatar"}

def overlay(initial,seed,profile):
    if profile in OLD:
        aligned.initial_values(initial,seed,profile)
        return aligned.overlay(initial,seed,profile)
    aligned.initial_values(initial,seed,"aligned_plain")
    words={}
    def put(at,val):
        assert at%8==0 and at not in words,(hex(at),profile)
        words[at]=val
    if profile.startswith("avatar_"):
        # AvatarRenderData::GetClothingItems uses +9464 as a nullable
        # NetAvatar pointer and +10404 for inline clothing storage.
        # NetAvatar::GetTransmutatedClothingItems returns this+540.
        # These offsets are independently checked against exact bodies.
        objects=[]
        for reg in range(9):
            base=initial[reg];objects.append(base)
            for j,off in enumerate(range(0,128,8)):
                child=0x35000000+(seed<<32)+(reg*16+j)*0x10000
                put(base+off,child)
                objects.append(child)
        for i,obj in enumerate(objects):
            linked=0x36000000+(seed<<32)+i*0x10000
            put(obj+9464,linked if profile=="avatar_linked" else 0)
            for off in (10400,10408,10416,10424):
                put(obj+off,0 if seed==0 else 0x0001000200030004)
            if profile=="avatar_linked":
                for off in (536,544,552,560):
                    put(linked+off,0 if seed==0 else 0x0001000200030004)
    elif profile.startswith("deque_"):
        if profile=="deque_index":initial[1]=seed
        for reg in range(9):
            base=initial[reg]
            if base<0x10000:continue
            block=0x37000000+(seed<<32)+reg*0x10000
            node=block+0x8000
            for off,value in ((0,block+seed*16),(8,block),(16,block+512),(24,node)):
                put(base+off,value)
            for j in range(-4,5):put(node+j*8,block+j*0x800)
            for off in range(0,128,8):put(block+off,0)
    else:
        assert profile=="wide_zero"
        for base in initial[:9]:
            for off in range(0,512,8):put(base+off,0)
    assert len(words)<=2048
    return words

def assert_avatar(available):
    a=available[0xde5a34]
    assert a["words"]==["360000a1","f9527c08","b4000068","aa0803e0","17ed206b","52851488","8b080000","d65f03c0"]
    assert available[0x92dbf0]["targets"]==[14393780]
    assert available[14393780]["words"]==["91087000","d65f03c0"]

def compile_replay(image,record,profile,actual_bytes):
    source=inspect.getsource(calls.native_case)
    def inject(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    inject("    for address,value in got.items():\n",
        "    assert immutable_image is None and not virtual_bytes\n"
        "    extra={}\n"
        "    if record is not None:\n"
        "        app,extra=glob.payload(initial,seed,'app_zero')\n"
        "        slot=bias+record['slot_va'];target=bias+record['target_va']\n"
        "        assert not extra.keys()&{slot,target}\n"
        "        extra[slot]=target;extra[target]=app\n"
        "        virtual_bytes.update(range(slot,slot+8));virtual_bytes.update(range(target,target+8))\n"
        "    fixture_words=overlay(initial,seed,profile)\n"
        "    assert not fixture_words.keys()&extra.keys()\n"
        "    extra.update(fixture_words)\n"
        "    assert not any(a<b+8 and b<a+8 for a in extra for b in got)\n"
        "    if len(extra)+len(got)>2048:return None,'fixture_overlay_budget'\n"
        "    got.update(extra)\n"
        "    allowed_image={a+j for a in got for j in range(8) if any(s[0]<=a+j-bias<s[2] for s in image.loads)}\n"
        "    for address,value in got.items():\n")
    inject("    all_reads=set()\n",
        "    all_reads=set()\n"
        "    for at,byte in actual_bytes.items():\n"
        "        address=bias+at\n"
        "        assert address not in allowed_image and not any(a<=address<b for a,b in intervals)\n"
        "        image_bytes[address]=byte\n"
        "        map_page(address&-PAGE);u.mem_write(address,bytes([byte]))\n")
    inject("    def access(uc,kind,addr,size,value,_):\n",
        "    def access(uc,kind,addr,size,value,_):\n"
        "        span=set(range(addr,addr+size))\n"
        "        if any(addr-bias<s[2] and addr+size-bias>s[0] for s in image.loads):\n"
        "            if kind==UC_MEM_WRITE or not span<=(allowed_image|image_bytes.keys()):\n"
        "                missing=sorted(span-allowed_image-image_bytes.keys())\n"
        "                block('unproved_image_access',pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind,missing=missing)\n"
        "                uc.emu_stop();return\n"
        "            image_reads.update(span&image_bytes.keys())\n"
        "        if kind!=UC_MEM_WRITE:all_reads.update(span)\n")
    inject('    return (initial,flags,vectors,native,root),None\n',
        '    native["image_bytes"]=sorted((a,image_bytes[a]) for a in image_reads)\n'
        '    native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls),image=image,record=record,profile=profile,actual_bytes=actual_bytes,
               glob=glob,overlay=overlay)
    exec(compile(source,"<expanded provenance replay>","exec"),scope)
    return scope["native_case"]

def discover(image,record,profile,va,available,seed):
    actual={}
    bias=lift.CODE_BIAS+(0x100000000 if seed else 0)
    # Only exact immutable bytes from the original hash-verified file may
    # be discovered. Each new mapping precedes a fresh complete execution.
    for attempt in range(65):
        diag={}
        run=compile_replay(image,record,profile,actual)
        fixture,reason=run(va,available,seed,diagnostic=diag)
        if reason is None:return fixture,None,diag,attempt
        if reason!="unproved_image_access" or diag.get("access")==17:
            return None,reason,diag,attempt
        missing=[at-bias for at in diag.get("missing",[])]
        if not missing or any(image.immutable(at,1) is None for at in missing):
            return None,reason,diag,attempt
        before=len(actual)
        for at in missing:
            page=at&~4095
            raw=image.immutable(page,4096)
            if raw is None:
                # Bounded fallback inside an exact immutable section.
                section=image.section(at,1)
                assert section is not None
                s=image.sections[section]
                lo=max(page,s[3]);hi=min(page+4096,s[3]+s[5])
                raw=image.immutable(lo,hi-lo)
                if raw is None:lo=at;raw=image.immutable(at,1)
            else:lo=page
            assert raw is not None
            actual.update((lo+j,b) for j,b in enumerate(raw))
        if not before<len(actual)<=65536:
            return None,"immutable_discovery_budget",diag,attempt
    return None,"immutable_discovery_attempt_budget",diag,65

def write_cpp(out,available,accepted):
    count=calls.write_cpp(out,available,accepted,immutable_evidence=True)
    runner=out/"call-runner.cpp"
    source=runner.read_text()
    for old,new in (("trace.size()>=2048","trace.size()>=8192"),("trace_count>2048","trace_count>8192"),
                    ("!image_count||image_count>65536","image_count>65536"),
                    ("!read_count||read_count>65536","read_count>65536")):
        assert source.count(old)==1,old
        source=source.replace(old,new)
    runner.write_text(source)
    return count

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16628
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    rejected_before={}
    for path,aid,accepted,considered in ((a.aligned,16407261679,449,894),(a.global_batch,16408370575,72,107),
                                          (a.fp_simd,16405348828,11,12)):
        roots,rejected=aligned.load_batch(path,aid,accepted,considered)
        for va in roots:rejected_before.pop(va,None)
        rejected_before.update(rejected)
    assert len(rejected_before)==374
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    calls.MAX_EXTENT=4096;calls.DEPTH=24;calls.BUDGET=2048
    base,_,_=calls.collect(data,a.leaf,a.previous)
    calls.MAX_EXTENT=MAX_EXTENT;calls.DEPTH=DEPTH;calls.BUDGET=BUDGET
    available,_,report=calls.collect(data,a.leaf,a.previous)
    assert set(base)<=set(available)
    assert_avatar(available)
    global_record=glob.binding(image,available)
    uses_global={}
    for va,row in sorted(available.items(),key=lambda p:p[1]["depth"]):
        uses_global[va]=va in glob.HELPERS or any(uses_global[t] for t in row["targets"])
    def unmodeled(va):
        r=native.get(va)
        return r and r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"] and available[va]["kind"]=="text"
    retry={va for va in rejected_before if va in available and unmodeled(va)}
    assert retry==rejected_before.keys()
    expanded={va for va in available if va not in base and unmodeled(va)}
    fresh={va for va in base if va not in retry and unmodeled(va)}
    assert not (retry&expanded or retry&fresh or expanded&fresh)
    def key(va):
        return (native[va]["scope"] not in PREFERRED,available[va]["size"],va)
    selected=sorted(retry,key=key)+sorted(expanded,key=key)+sorted(fresh,key=key)
    assert 1<=a.limit<=2000
    selected=selected[:a.limit]
    a.out.mkdir()
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in selected:
            failures={};row=available[va]
            category="retry" if va in retry else "expanded" if va in expanded else "fresh"
            # Old profiles only when closure bounds are new, or a previous
            # failure may be affected by larger budget/exact image evidence.
            prior=rejected_before.get(va)
            reasons=set(x["reason"] for x in json.loads(prior["reasons"]).values()) if prior else set()
            profiles=NEW+(OLD if category!="retry" or reasons&{"no_complete_return","unproved_global_image_access","unobserved_virtual_binding_bytes"} else ())
            # Prefer ordinary fixtures for new structural candidates.
            if category!="retry":profiles=OLD+NEW
            record=global_record if uses_global[va] else None
            for profile in profiles:
                fixtures=[];attempts=[]
                for seed in (0,1):
                    fixture,reason,diag,n=discover(image,record,profile,va,available,seed)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag,"discovery_restarts":n};break
                    fixtures.append(fixture);attempts.append(n)
                if len(fixtures)!=2:continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if record else ""
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,category=category,profile=profile,global_binding=bool(record),
                    seeds=[dict(seed=seed,discovery_restarts=attempts[seed],image_bytes=len(fixture[3]["image_bytes"]),
                                read_bytes=len(fixture[3]["reads"])) for seed,fixture in enumerate(fixtures)]))
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],category=category,reasons=json.dumps(failures,sort_keys=True)))
    # Footer follows all fixtures and is checked by compiled parser.
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","category","reasons"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"expanded-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(global_record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        source_rejection_artifacts=[16407261679,16408370575,16405348828],
        eligible=len(retry|expanded|fresh),considered=len(selected),lifted=len(accepted),
        eligible_by_category=dict(retry=len(retry),expanded=len(expanded),fresh=len(fresh)),
        considered_by_category=dict(collections.Counter("retry" if va in retry else "expanded" if va in expanded else "fresh" for va in selected)),
        accepted_by_category=dict(collections.Counter(r["category"] for r in evidence)),
        max_extent=MAX_EXTENT,depth_limit=DEPTH,execution_budget=BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        profile_counts=dict(collections.Counter(available[va]["bulk_fixture_profile"] for va in accepted)),
        classification="candidate_until_compiled_full_state_trace_read_write_replay")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[va] for va in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=va,native_cases_passed=2) for va in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","aligned","global_batch","fp_simd","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
