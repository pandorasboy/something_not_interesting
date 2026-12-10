#!/usr/bin/env python3
"""Recover pending feature-switch, callback-pointer and deque iterator roots.

Keep historic recovery fixture constructors immutable. New hypotheses are
explicit initial storage; never patch a native execution after a failure.
A function pointer may be stored, but not invoked via an unproved target.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import struct

import recovery_targets as rt
import object_batch as obj
import fde_batch as fde
import provenance_batch as prov
import extra_fp
import extra_integer_simd
from local_fp import calls, lift
import local_fp as local
import global_batch as glob
from elf_image import Image

CATALOG = 16434592363
SWITCHES = (0x1489a98, 0x14a9454)
JOBS = (0x14d5f30, 0x14ec9e4)
DEQUE_ASSIGN = (0x167e250,0x167e500,0x167e774,0x1682cfc,0x1686f28,0x16872f0,0x16875a0,
                0x168d724,0x168d8b4,0x168d9fc,0x16915dc,0x1693930,0x1693be8,0x1693d78)
DEQUE_VALUE = (0x1663ab4,0x1664068,0x1664638,0x166b81c,0x1671f14,0x167296c,0x1672f50)
ROOTS = SWITCHES + JOBS + DEQUE_ASSIGN + DEQUE_VALUE
# The exact earlier rejected reads, plus the alternate branch of waitForPrimaryStoreUpdates.
SLOTS = (0x1dfaf48, 0x1dff378, 0x14ec9e4 + 15*4 - (0x14ec9e4 + 15*4)%4096 + 9486336 + 3968)


def function_slots(image, text, symbols):
    out = {}
    for slot in SLOTS:
        rels = image.reloc_by_offset.get(slot, [])
        if slot%8 or len(rels)!=1 or image.file_bytes(slot,8) is None:
            continue
        r=rels[0]
        if r.kind!=1025 or r.addend or not r.symbol:
            continue
        s=image.symbols[r.symbol]
        va,size=s["va"],s["size"]
        if s["info"]&15!=2 or not 0<s["section"]<len(image.sections):
            continue
        if not (va in symbols and {n for n,_ in symbols[va]}=={size}
                and size>=4 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):
            continue
        raw=image.file_bytes(va,size)
        if raw is None:
            continue
        out[slot]=dict(slot_va=slot,target_va=va,size=size,symbol=s["name"],symbol_index=r.symbol,
            relocation_type=r.kind,addend=r.addend,encoding=r.encoding,mode="function_pointer_value",
            seed_values=[],body_sha256=hashlib.sha256(raw).hexdigest())
    return out


def deque_spec(va, available):
    sizes=set()
    for t in calls.closure(va,available):
        r=available[t]
        if any("_S_buffer_sizeEv" in name for name in r["aliases"]):
            sizes.update(o[3] for o in r["ops"] if o[0]=="const" and o[1]==0)
    if len(sizes)!=1:
        return None
    size=sizes.pop()
    if not 1<=size<=512:
        return None
    return size,512//size


def deque_overlay(initial,seed,va,spec):
    size,count=spec
    assert count>=2
    base=0x39000000+(seed<<32)
    nodes=base+0x1000
    buffers=[base+0x2000+i*0x1000 for i in range(3)]
    index=1 if seed==0 else 0
    first=buffers[1]
    initial[1]=1
    words={nodes+i*8:b for i,b in enumerate(buffers)}
    fields=(first+index*size,first,first+count*size,nodes+8)
    for i,v in enumerate(fields):
        words[initial[0]+8*i]=v
        if va in DEQUE_VALUE:
            words[initial[8]+8*i]=0
    return words


def overlay(initial,seed,va,profile,spec):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    if va in DEQUE_ASSIGN+DEQUE_VALUE:
        return deque_overlay(initial,seed,va,spec)
    words=rt.facade(initial,seed,va,profile)
    if va in SWITCHES:
        manager=0x3a010000+(seed<<32)
        # Exact callee adds 840 then reads/writes +16. Both seeds
        # deliberately distinguish clearing bit 0 and testing/setting bit 1.
        words[manager+0x358]=3 if seed==0 else 0
        if va==SWITCHES[1] and seed==1:
            words[manager+0x358]=2
    if va==JOBS[1]:
        # Exact get status dependency reads manager + 944 + 632.
        # Test the two explicitly selected callback-storage paths.
        words[0x3a010628+(seed<<32)]=seed
    return words


def validate(va,seed,case,bindings,spec):
    initial,_,_,state,root=case
    bias=root-va
    if va in rt.FACADE and not {pc-bias for pc in state["trace"]}.intersection(rt.HELPERS):
        return "shared_helper_not_executed"
    seeded={a+j for a,_ in state["got"] for j in range(8)}
    immutable={a for a,_ in state["image_bytes"]}
    sp=initial[32]
    missing=sorted(a for a in state["reads"] if a not in seeded and a not in immutable and not sp-0x10000<=a<sp+0x10000)
    if missing:
        return "unseeded_read:"+",".join(hex(a) for a in missing[:16])
    writes=dict(state["writes"])
    if va==SWITCHES[0]:
        addr=0x3a010358+(seed<<32)
        if any(writes.get(addr+i)!=b for i,b in enumerate((2).to_bytes(8,"little"))):
            return "feature_switch_mask_mismatch"
    elif va==SWITCHES[1]:
        if state["registers"][0]!=1:
            return "feature_switch_query_mismatch"
    elif va in JOBS:
        if not bindings:
            return "no_proven_callback_relocation"
        for r in bindings:
            slot=bias+r["slot_va"]
            target=bias+r["target_va"]
            if not set(range(slot,slot+8))<=set(state["reads"]):
                return "unobserved_callback_slot"
            if r["target_va"]==va:
                # This is the currently executing root, not a second callback
                # invocation. Closed-control-flow checks still enforce every edge.
                if state["trace"][0]!=target or state["trace"].count(target)!=1:
                    return "callback_reentry_outside_scope"
            elif any(target<=pc<target+r["size"] for pc in state["trace"]):
                return "callback_execution_outside_scope"
            needle=target.to_bytes(8,"little")
            if not any(all(writes.get(a+i)==b for i,b in enumerate(needle)) for a in writes):
                return "callback_pointer_not_stored"
    else:
        size,count=spec
        base=0x39000000+(seed<<32)
        nodes=base+0x1000
        first=base+0x3000 if seed==0 else base+0x2000
        expected=(first if seed==0 else first+(count-1)*size,first,first+count*size,nodes+(8 if seed==0 else 0))
        output=initial[0] if va in DEQUE_ASSIGN else initial[8]
        before={a+j:(v>>(8*j))&255 for a,v in state["got"] for j in range(8)}
        actual=tuple(int.from_bytes(bytes(writes.get(output+8*i+j,before.get(output+8*i+j,0)) for j in range(8)),"little") for i in range(4))
        if actual!=expected:
            return "deque_fields_mismatch:"+repr((actual,expected))
        if va in DEQUE_ASSIGN and state["registers"][0]!=initial[0]:
            return "deque_this_return_mismatch"
        if va in DEQUE_VALUE and set(range(initial[0],initial[0]+32))&writes.keys():
            return "deque_const_input_modified"
    return None


def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17100
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    prior={int(r["elf_va"],16) for r in local.read_tsv(a.rejected/"rejected-candidates.tsv")}
    deque_prior={int(r["elf_va"],16) for r in local.read_tsv(a.provenance/"rejected-candidates.tsv")}
    assert set(SWITCHES+JOBS)==prior and set(DEQUE_ASSIGN+DEQUE_VALUE)<=deque_prior
    assert len(set(ROOTS))==25
    roots=(JOBS[1],) if a.last_only else ROOTS
    if a.last_only:
        assert a.latest is not None
        assert {int(r["elf_va"],16) for r in local.read_tsv(a.latest/"rejected-candidates.tsv")}==set(roots)
        report=json.loads((a.latest/"coverage.json").read_text())
        assert report["elf_sha256"]==lift.SHA and report["lifted"]==24 and report["considered"]==25
        assert (a.latest/"native-cpp-result.txt").read_text().strip()=="48 direct native/compiled C++ fixture cases passed"
    for va in roots:
        n=native[va]
        assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    text,symbols=lift.read_elf(data)
    slots=function_slots(image,text,symbols)
    a.out.mkdir()
    (a.out/"function-slots.json").write_text(json.dumps(list(slots.values()),indent=2)+"\n")
    print("Proven callback slots:",[(hex(s),r["symbol"],hex(r["target_va"])) for s,r in slots.items()],flush=True)
    record=glob.binding(image,available)
    accepted=[];rejected=[];evidence=[];inspection={}
    original=prov.overlay
    old_source=inspect.getsource
    inspect.getsource=rt.instrumented_source
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in roots:
                if va not in available:
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason="not_in_exact_closed_graph",diagnostics="{}"))
                    continue
                row=available[va]
                deps=calls.closure(va,available)
                for t in deps:
                    r=available[t]
                    inspection[f"{t:08x}"]={k:r[k] for k in ("size","kind","words","ops","targets","aliases")}
                spec=deque_spec(va,available) if va in DEQUE_ASSIGN+DEQUE_VALUE else None
                if va in DEQUE_ASSIGN+DEQUE_VALUE and (not spec or spec[1]<2):
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason="unproved_deque_block_size",diagnostics="{}"))
                    continue
                profile="deque_subtract" if spec else "facade_chain"
                def fixture_overlay(initial,seed,active):
                    assert active==profile
                    return overlay(initial,seed,va,active,spec)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failures={}
                for seed in (0,1):
                    case,reason,diag,restarts,bindings=obj.discover(image,record if uses_global[va] else None,profile,va,available,seed,slots if va in JOBS else {})
                    if reason is None:
                        reason=validate(va,seed,case,bindings,spec)
                    if reason:
                        failures=dict(seed=seed,reason=reason,diagnostic=diag,discovery_restarts=restarts)
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,discovery_restarts=restarts,bindings=bindings,
                        image_bytes=len(case[3]["image_bytes"]),read_bytes=len(case[3]["reads"]),trace_steps=len(case[3]["trace"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason=failures["reason"],diagnostics=json.dumps(failures,sort_keys=True)))
                    continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if uses_global[va] else ""
                for seed,case in enumerate(cases):
                    calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,deque_spec=spec,seeds=seeds,
                    fde_dependencies=sorted(t for t in deps if available[t]["kind"]=="eh_frame")))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay=original
        inspect.getsource=old_source
    assert len(accepted)+len(rejected)==len(roots)
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reason","diagnostics"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_rejection_artifacts=[16432673233,16410486587]+([16434867307] if a.last_only else []),
        considered=len(roots),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        classification="candidate_until_compiled_full_state_replay_and_catalog")
    if accepted:
        accepted.sort()
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
    print("accepted:"," ".join(hex(v) for v in accepted),flush=True)
    for r in rejected:
        print("rejected",r["elf_va"],r["reason"],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","rejected","provenance","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--last-only",action="store_true")
    p.add_argument("--latest",type=pathlib.Path)
    generate(p.parse_args())
