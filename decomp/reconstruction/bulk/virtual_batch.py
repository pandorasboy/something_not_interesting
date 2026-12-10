#!/usr/bin/env python3
"""Conditional primary-vtable roots with conservative forward CFG joins.

All indirect targets derive from the exact primary vtable of the dynamic
member symbol's owner. Only the root is conditionally bound; its callees
must already be direct-closed. Every bound byte must be read in both cases.
This does not establish a dynamic subclass set, object ABI or loader state.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import sys
import fde_batch as fde
import provenance_batch as prov
import object_batch as obj
import global_batch as glob
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"virtual"))
import lift_virtual as virtual

CATALOG=16410979521
PROFILES=("aligned_plain","wide_zero","aligned_fields","aligned_terminal","aligned_nested","aligned_normal")

def cfg_decoder():
    source=inspect.getsource(virtual.decode_root)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace("    memory_valid=True\n","    memory_valid=True\n    merges=collections.defaultdict(list)\n    fallthrough=True\n")
    replace("        pc=va+i*4\n",
        "        pc=va+i*4\n"
        "        incoming=merges.pop(i,[])\n"
        "        if fallthrough:incoming.append((known.copy(),memory_valid))\n"
        "        if not incoming:return None,'unreachable_instruction'\n"
        "        known={reg:value for reg,value in incoming[0][0].items() if all(s[0].get(reg)==value for s in incoming[1:])}\n"
        "        memory_valid=all(s[1] for s in incoming)\n")
    replace("        elif w&0xfc000000 in (0x94000000,0x14000000):\n",
        "        elif w&0xfc000000 in (0x94000000,0x14000000) and not (w&0xfc000000==0x14000000 and va<=pc+4*lift.sign_value(w&0x3ffffff,26)<va+len(words)*4):\n")
    replace('            if kind in lift.BRANCHES:return None,"nonlinear_root"\n            if kind in ("load","acquireload"):\n',
        '            if kind in lift.BRANCHES:\n'
        '                target_index=i+imm\n'
        '                if not i<target_index<len(words):return None,"backward_or_external_branch"\n'
        '                merges[target_index].append((known.copy(),memory_valid))\n'
        '            elif kind in ("load","acquireload"):\n')
    replace('                known={31:("number",0),32:known.get(32)}\n',
        '                known={31:("number",0),32:known.get(32)}\n                memory_valid=False\n')
    replace('        if op[0] in ("return","tail","virtual_tail") and i!=len(words)-1:\n            return None,"early_terminal_in_linear_root"\n',
        '        fallthrough=op[0] not in ("return","tail","virtual_tail","branch")\n')
    scope=dict(vars(virtual))
    exec(compile(source,"<forward primary-vtable proof>","exec"),scope)
    return scope["decode_root"]

def self_test(decode):
    table=dict(owner="Test",address_point=0x8000,slots={8:dict(slot_offset=8,slot_va=0x8008,target_va=0x2000)})
    deps={0x2000:dict(depth=0,expanded_instruction_bound=1,contains_internal_loop=False,contains_fp=False)}
    row,why=decode(0x1000,[0xf9400008,0xf9400508,0xd61f0100],table,deps)
    assert why is None and row["ops"][-1]==("virtual_tail",8,0,0x2000,64)
    # cbz x1, +2; nop; ldr x8,[x0]; ldr x8,[x8,#8]; br x8.
    row,why=decode(0x1000,[0xb4000041,0xd503201f,0xf9400008,0xf9400508,0xd61f0100],table,deps)
    assert why is None and row["virtual_sites"]==1
    # One path clobbers x0 before join: no valid primary this provenance.
    assert decode(0x1000,[0xb4000041,0xaa0203e0,0xf9400008,0xf9400508,0xd61f0100],table,deps)[1]=="unproven_indirect_register"
    # A backward branch is never accepted by this forward-only proof.
    assert decode(0x1000,[0xb4000001,0xf9400008,0xf9400508,0xd61f0100],table,deps)[1]=="backward_or_external_branch"

def discover_factory():
    source=inspect.getsource(obj.replay)
    old="assert immutable_image is None and not virtual_bytes"
    assert source.count(old)==1
    source=source.replace(old,"assert immutable_image is None")
    old="source=inspect.getsource(calls.native_case)"
    assert source.count(old)==1
    source=source.replace(old,
        'source=inspect.getsource(calls.native_case).replace("    virtual_bytes=set()","    initial[0]&=~15\\n    virtual_bytes=set()")')
    old='"    fixture_words=tree_overlay(initial,seed,profile)\\n"'
    assert source.count(old)==1
    source=source.replace(old,old+'\n        "    fixture_words.pop(initial[0],None)\\n"')
    scope=dict(vars(obj))
    exec(compile(source,"<primary virtual replay adapter>","exec"),scope)
    exec(compile(inspect.getsource(obj.discover),"<primary virtual discovery adapter>","exec"),scope)
    return scope["discover"]

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16867
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    base,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    text,symbols=lift.read_elf(data)
    tables,table_report=virtual.primary_tables(image,set(symbols))
    decode=cfg_decoder();self_test(decode)
    rejected=collections.Counter()
    selected={};ordered=sorted(symbols)
    indirect_words=0
    for i,va in enumerate(ordered):
        r=native.get(va)
        if va in base or not r or r["defined_symbol"]!="1" or r["machine_lift"] or r["semantic_model"]:continue
        sizes={n for n,_ in symbols[va]}
        if len(sizes)!=1:continue
        n=next(iter(sizes))
        if not(4<=n<=fde.MAX_EXTENT and n%4==0 and va%4==0 and text[3]<=va<va+n<=text[3]+text[5]):continue
        if i+1<len(ordered) and ordered[i+1]<va+n:continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(n//4),data,off)
        if not any(w&0xfffffc1f in (0xd61f0000,0xd63f0000) for w in words):continue
        indirect_words+=1
        table=virtual.owner_for(r["name"],tables)
        if table is None:rejected["no_exact_primary_owner"]+=1;continue
        row,why=decode(va,words,table,base)
        if why:rejected[why]+=1;continue
        row.update(va=va,size=n,words=[f"{w:08x}" for w in words],aliases=sorted({name for _,name in symbols[va]}),kind="text")
        selected[va]=row
    candidates=sorted(selected,key=lambda va:(native[va]["scope"] not in prov.PREFERRED,selected[va]["size"],va))
    assert 1<=a.limit<=1000
    eligible=len(candidates);candidates=candidates[:a.limit]
    a.out.mkdir()
    print(json.dumps(dict(table_report=table_report,indirect_words=indirect_words,
        eligible=eligible,rejected=dict(rejected)),indent=2),flush=True)
    discover=discover_factory()
    record=glob.binding(image,base)
    accepted=[];failed=[];evidence=[]
    available=dict(base);available.update(selected)
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in candidates:
            row=available[va];failures={};deps=calls.closure(va,available)
            assert all(t==va or t in base for t in deps)
            use_global=any(t in glob.HELPERS for t in deps)
            for profile in PROFILES:
                fixtures=[];seeds=[]
                for seed in (0,1):
                    fixture,why,diag,n,bindings=discover(image,record if use_global else None,
                        profile,va,available,seed,{})
                    if why:
                        failures[profile]={"reason":why,"diagnostic":diag,"discovery_restarts":n};break
                    assert not bindings
                    sites={va+i*4 for i,o in enumerate(row["ops"]) if o[0] in ("virtual_call","virtual_tail")}
                    bias=lift.CODE_BIAS+(seed<<32)
                    if not any(pc-bias in sites for pc in fixture[3]["trace"]):
                        failures[profile]={"reason":"no_executed_virtual_site","diagnostic":{}};break
                    fixtures.append(fixture)
                    seeds.append(dict(seed=seed,discovery_restarts=n,image_bytes=len(fixture[3]["image_bytes"]),
                                      read_bytes=len(fixture[3]["reads"])))
                if len(fixtures)!=2:continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if use_global else ""
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,profile=profile,global_binding=use_global,seeds=seeds,
                    fde_dependencies=sorted(t for t in deps if available[t]["kind"]=="eh_frame"),
                    virtual_binding=row["virtual_binding"],virtual_sites=row["virtual_sites"]))
                accepted.append(va);break
            else:failed.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");w.writeheader();w.writerows(failed)
    (a.out/"virtual-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,eligible=eligible,considered=len(candidates),lifted=len(accepted),
        table_report=table_report,indirect_words=indirect_words,structural_rejections=dict(rejected),
        max_extent=fde.MAX_EXTENT,depth_limit=fde.DEPTH,execution_budget=fde.BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        distinct_fde_dependencies=len({t for r in evidence for t in r["fde_dependencies"]}),
        virtual_sites=sum(r["virtual_sites"] for r in evidence),
        profile_counts=dict(collections.Counter(available[v]["bulk_fixture_profile"] for v in accepted)),
        classification="conditional_primary_vtable_forward_cfg_candidate_until_compiled_full_state_trace_read_write_replay")
    assert len(accepted)+len(failed)==len(candidates)
    if accepted:
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=1000)
    generate(p.parse_args())
