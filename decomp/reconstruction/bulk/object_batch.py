#!/usr/bin/env python3
"""Retry diagnosed tree traversal and exact defined-object relocation failures.

The tree fixtures are coherent synthetic node graphs. For selected ELF
objects, the GLOB_DAT slot binds to the exact defined symbol. Read-only
objects use original immutable file bytes; selected small writable scalar
objects use explicitly synthetic seed values. No actual runtime state,
interposition, concurrent tree modification or C++ object ABI is claimed.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import fde_batch as fde
import provenance_batch as prov
import global_batch as glob
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16410979521
BIAS=lift.CODE_BIAS
TREE_HELPERS=(0x17a73c0,0x17a7480)
READONLY={"DES_SPtrans","CAST_S_table0","CAST_S_table4","C_ONE_THOUSAND",
          "GostR3411_94_TestParamSet","CryptoProKeyMeshingKey"}
SCALARS={
    "g_screenSizeX":(640,1280),"g_screenSizeY":(480,720),
    "g_emulatedPlatformID":(0,1),"g_winVideoScreenY":(480,720),
    "g_fakePrimaryScreenSizeX":(640,1280),"g_orientation":(0,1),
    "g_IsChatInput":(0,1),"g_bBgfxInited":(0,1),
}

def objects(image):
    out={}
    for slot,rels in image.reloc_by_offset.items():
        if slot%8 or len(rels)!=1 or image.file_bytes(slot,8) is None:continue
        r=rels[0]
        if r.kind!=1025 or r.addend or not r.symbol:continue
        s=image.symbols[r.symbol]
        name=s["name"];size=s["size"];va=s["va"]
        if name not in READONLY|SCALARS.keys() or s["info"]&15!=1:continue
        if not 0<s["section"]<len(image.sections) or not size:continue
        seg=image.segment(va,size)
        if seg is None or not image.sections[s["section"]][2]&2:continue
        if name in READONLY:
            if size>65536 or image.immutable(va,size) is None:continue
            mode="immutable_object"
        else:
            if size not in (1,2,4,8) or va%size or (va&7)+size>8:continue
            if not seg[4]&2 or image.overlaps_reloc(va,size):continue
            if any(x>=1<<(size*8) for x in SCALARS[name]):continue
            mode="synthetic_scalar"
        out[slot]=dict(slot_va=slot,target_va=va,size=size,symbol=name,
                       symbol_index=r.symbol,relocation_type=r.kind,
                       addend=r.addend,encoding=r.encoding,mode=mode,
                       seed_values=list(SCALARS[name]) if mode=="synthetic_scalar" else [])
    return out

def tree_overlay(initial,seed,profile):
    if not profile.startswith("tree_"):
        return prov.overlay(initial,seed,profile)
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    words={}
    def put(a,v):
        assert a%8==0 and a not in words
        words[a]=v
    for i,base in enumerate(initial[:9]):
        alloc=0x39000000+(seed<<32)+i*0x10000
        header,root,left,right=[alloc+0x100*j for j in (1,2,3,4)]
        if profile=="tree_direct":
            # Direct helper receives a node, not an iterator wrapper.
            if seed==0:root=base
            else:right=base
        def node(at,color,parent,l,r):
            put(at,color);put(at+8,parent);put(at+16,l);put(at+24,r)
        node(header,0,root,left,right)
        node(root,1,header,left,right)
        node(left,0,root,0,0)
        node(right,0,root,0,0)
        if profile!="tree_direct":
            chosen=root if seed==0 else right
            if profile=="tree_header" and seed==1:chosen=header
            put(base,chosen)
    return words

def check_helpers(available):
    # Exact node-field instructions and both return extents from the
    # independently recovered unwind records.
    a,b=(available[x] for x in TREE_HELPERS)
    assert a["kind"]==b["kind"]=="eh_frame" and a["size"]==96 and b["size"]==112
    assert a["words"][:4]==["aa0003e2","f9400c00","b5000060","14000005"]
    assert b["words"][:5]==["aa0003e2","b9400000","350000a0","f9400440","f9400400"]
    assert not a["targets"] and not b["targets"]

def replay(image,record,profile,actual_bytes,bound):
    source=inspect.getsource(calls.native_case)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace("    for address,value in got.items():\n",
        "    assert immutable_image is None and not virtual_bytes\n"
        "    extra={};scalar_bytes=set();scalar_words={}\n"
        "    if record is not None:\n"
        "        app,extra=glob.payload(initial,seed,'app_zero')\n"
        "        slot=bias+record['slot_va'];target=bias+record['target_va']\n"
        "        extra[slot]=target;extra[target]=app\n"
        "        virtual_bytes.update(range(slot,slot+8));virtual_bytes.update(range(target,target+8))\n"
        "    fixture_words=tree_overlay(initial,seed,profile)\n"
        "    assert not fixture_words.keys()&extra.keys()\n"
        "    extra.update(fixture_words)\n"
        "    for r in bound.values():\n"
        "        slot=bias+r['slot_va'];target=bias+r['target_va']\n"
        "        if slot in extra or slot in got:return None,'object_overlay_conflict'\n"
        "        extra[slot]=target\n"
        "        virtual_bytes.update(range(slot,slot+8))\n"
        "        if r['mode']=='synthetic_scalar':\n"
        "            base=target&~7;span=set(range(target,target+r['size']))\n"
        "            if span&scalar_bytes or base in extra or base in got:return None,'scalar_overlay_conflict'\n"
        "            scalar_bytes.update(span)\n"
        "            scalar_words[base]=scalar_words.get(base,0)|(r['seed_values'][seed]<<((target-base)*8))\n"
        "    if extra.keys()&scalar_words.keys():return None,'scalar_overlay_conflict'\n"
        "    extra.update(scalar_words)\n"
        "    if any(a<b+8 and b<a+8 for a in extra for b in got):return None,'fixture_overlay_conflict'\n"
        "    if len(extra)+len(got)>2048:return None,'fixture_overlay_budget'\n"
        "    got.update(extra)\n"
        "    allowed_image={a+j for a in got for j in range(8) if any(s[0]<=a+j-bias<s[2] for s in image.loads)}\n"
        "    allowed_image.difference_update(a+j for a in scalar_words for j in range(8))\n"
        "    allowed_image.update(scalar_bytes)\n"
        "    for address,value in got.items():\n")
    replace("    all_reads=set()\n",
        "    all_reads=set()\n"
        "    for at,byte in actual_bytes.items():\n"
        "        address=bias+at\n"
        "        if any(a<=address<b for a,b in intervals) or any(a<=address<a+8 for a in got):continue\n"
        "        image_bytes[address]=byte\n"
        "        map_page(address&-PAGE);u.mem_write(address,bytes([byte]))\n")
    replace("    def access(uc,kind,addr,size,value,_):\n",
        "    def access(uc,kind,addr,size,value,_):\n"
        "        span=set(range(addr,addr+size))\n"
        "        if any(addr-bias<s[2] and addr+size-bias>s[0] for s in image.loads):\n"
        "            if kind==UC_MEM_WRITE or not span<=(allowed_image|image_bytes.keys()):\n"
        "                missing=sorted(span-allowed_image-image_bytes.keys())\n"
        "                block('unproved_image_access',pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind,missing=missing)\n"
        "                uc.emu_stop();return\n"
        "            image_reads.update(span&image_bytes.keys())\n"
        "        if kind!=UC_MEM_WRITE:all_reads.update(span)\n")
    replace('    return (initial,flags,vectors,native,root),None\n',
        '    native["image_bytes"]=sorted((a,image_bytes[a]) for a in image_reads)\n'
        '    native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    scope=dict(vars(calls),image=image,record=record,profile=profile,actual_bytes=actual_bytes,bound=bound,
               glob=glob,tree_overlay=tree_overlay)
    exec(compile(source,"<exact data object and tree replay>","exec"),scope)
    return scope["native_case"]

def discover(image,record,profile,va,available,seed,slots):
    actual={};bound={};bias=BIAS+(0x100000000 if seed else 0)
    for attempt in range(65):
        diag={}
        fixture,reason=replay(image,record,profile,actual,bound)(va,available,seed,diagnostic=diag)
        if reason is None:return fixture,None,diag,attempt,list(bound.values())
        if reason!="unproved_image_access" or diag.get("access")==17:
            return None,reason,diag,attempt,[]
        missing=[a-bias for a in diag.get("missing",[])]
        if not missing:return None,reason,diag,attempt,[]
        before=(len(actual),len(bound))
        for at in missing:
            slot=at&~7
            if slot in slots and slot not in bound:
                bound[slot]=slots[slot]
            elif image.immutable(at,1) is not None:
                page=at&~4095;lo=page
                raw=image.immutable(lo,4096)
                if raw is None:
                    section=image.section(at,1)
                    if section is None:return None,reason,diag,attempt,[]
                    s=image.sections[section];lo=max(page,s[3]);hi=min(page+4096,s[3]+s[5])
                    raw=image.immutable(lo,hi-lo)
                    if raw is None:lo=at;raw=image.immutable(at,1)
                actual.update((lo+j,b) for j,b in enumerate(raw))
            elif slot in bound:
                continue
            else:return None,reason,diag,attempt,[]
        if before==(len(actual),len(bound)) or len(actual)>65536 or len(bound)>16:
            return None,"object_discovery_budget",diag,attempt,[]
    return None,"object_discovery_attempt_budget",diag,65,[]

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);slots=objects(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16867
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    check_helpers(available)
    record=glob.binding(image,available)
    a.out.mkdir()
    rejected_before={}
    for path,accepted,considered in ((a.provenance,134,378),(a.fde,105,265)):
        report=json.loads((path/"coverage.json").read_text())
        assert report["elf_sha256"]==lift.SHA and report["lifted"]==accepted and report["considered"]==considered
        assert (path/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
        for r in local.read_tsv(path/"rejected-candidates.tsv"):
            va=int(r["elf_va"],16)
            assert va not in rejected_before and va in available and not native[va]["machine_lift"] and not native[va]["semantic_model"]
            rejected_before[va]=r
    assert len(rejected_before)==404
    candidate={}
    for va,r in rejected_before.items():
        reasons=json.loads(r["reasons"])
        deps=calls.closure(va,available)
        tree=bool(set(deps)&set(TREE_HELPERS))
        retry_profiles=[]
        for profile,f in reasons.items():
            if f["reason"]!="unproved_image_access":continue
            d=f["diagnostic"]
            for at in d.get("missing",[]):
                base=BIAS+(0x100000000 if at>=BIAS+0x100000000 else 0)
                if ((at-base)&~7) in slots:
                    retry_profiles.append(profile);break
        profiles=[]
        if tree:
            profiles.extend(("tree_iterator","tree_direct"))
            if "operator--" in r["name"]:profiles.append("tree_header")
        profiles.extend(p for p in retry_profiles if p not in profiles)
        if profiles:candidate[va]=(tree,profiles)
    selected=sorted(candidate,key=lambda va:(native[va]["scope"] not in prov.PREFERRED,available[va]["size"],va))
    print(json.dumps(dict(eligible=len(selected),tree_candidates=sum(t for t,p in candidate.values()),
                         exact_objects=list(slots.values())),indent=2),flush=True)
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in selected:
            row=available[va];tree,profiles=candidate[va];failures={}
            for profile in profiles:
                fixtures=[];seeds=[]
                for seed in (0,1):
                    fixture,reason,diag,n,bindings=discover(image,record if uses_global[va] else None,profile,va,available,seed,slots)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag,"discovery_restarts":n};break
                    fixtures.append(fixture)
                    seeds.append(dict(seed=seed,discovery_restarts=n,image_bytes=len(fixture[3]["image_bytes"]),
                         read_bytes=len(fixture[3]["reads"]),object_bindings=bindings))
                if len(fixtures)!=2:continue
                # Only a new input topology or actually used new binding
                # can receive credit; no unchanged retries.
                if not profile.startswith("tree_") and not all(s["object_bindings"] for s in seeds):
                    failures[profile]={"reason":"no_new_observed_binding","diagnostic":{}};continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if uses_global[va] else ""
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,profile=profile,global_binding=uses_global[va],seeds=seeds,
                    fde_dependencies=sorted(t for t in calls.closure(va,available) if available[t]["kind"]=="eh_frame")))
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"object-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    (a.out/"object-slots.json").write_text(json.dumps(list(slots.values()),indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,source_rejection_artifacts=[16410486587,16411540172],
        eligible=len(selected),considered=len(selected),lifted=len(accepted),tree_candidates=sum(t for t,p in candidate.values()),
        max_extent=fde.MAX_EXTENT,depth_limit=fde.DEPTH,execution_budget=fde.BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        conditional_object_roots=sum(any(s["object_bindings"] for s in r["seeds"]) for r in evidence),
        synthetic_scalar_roots=sum(any(b["mode"]=="synthetic_scalar" for s in r["seeds"] for b in s["object_bindings"]) for r in evidence),
        distinct_fde_dependencies=len({t for r in evidence for t in r["fde_dependencies"]}),
        profile_counts=dict(collections.Counter(available[v]["bulk_fixture_profile"] for v in accepted)),
        classification="exact_object_and_tree_candidate_until_compiled_full_state_trace_read_write_replay")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","provenance","fde","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
