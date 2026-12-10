#!/usr/bin/env python3
"""Targeted range fixture recovery for previously rejected container methods.

Exact decoded pointer increments establish the fixture stride. Both seeds
are valid contiguous synthetic ranges, not claims about allocator internals.
The empty and two-element routes must pass the unmodified native harness;
no execution-time memory repair or speculative imported implementation.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import sys

import fde_batch as fde
import provenance_batch as prov
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
from elf_image import Image
import local_fp as local

DESTROY=(0x155da98,0x155ed54,0x15648b0,0x1565e68,0x1566144,0x1567750,
         0x1569018,0x1576410,0x15917d4,0x1593e0c,0x15973c4,0x15a570c,
         0x15a5c58,0x15bcf68,0x15bd674,0x16203fc,0x1629ca0)
ERASE=(0x1565f14,0x15693a4,0x156e208,0x156e294,0x160d3b4)
FILL=(0x160e378,0x1612f44)
ROOTS=DESTROY+ERASE+FILL
CATALOG=16438493218
ITERATORS={0x15973c4:(0x15e806c,1,"91000401"),0x15a5c58:(0x15f5f28,16,"91004001"),0x16203fc:(0x164ecb8,4,"91001001")}
ITERATOR_WORDS=["d10043ff","f90007e0","f94007e0","f9400000",None,"f94007e0","f9000001","f94007e0","910043ff","d65f03c0"]

def increment_evidence(va,available):
    """Only exact increment forms in the loop or iterator ++ helper."""
    evidence=set()
    deps=calls.closure(va,available)
    if va in ITERATORS:
        target,stride,word=ITERATORS[va]
        assert target in deps and available[target]["kind"]=="text"
        r=available[target]
        expected=list(ITERATOR_WORDS);expected[4]=word
        assert r["words"]==expected and not r["targets"]
        assert any("normal_iterator" in n and n.endswith("ppEv") for n in r["aliases"])
        assert list(r["ops"][4])==["add",1,0,stride,64]
        return stride,[(target,4,stride)]
    for t in deps:
        row=available[t]
        if row["kind"]!="text":continue
        aliases=row["aliases"]
        destroy=any(n.startswith("_ZSt8_DestroyI") for n in aliases)
        fill=any(n.startswith(("_ZSt8__fill_aI","_ZSt9__fill_a1I","_ZSt4fillI")) for n in aliases)
        inc=any("normal_iterator" in n and ("ppEv" in n or "ppEi" in n) for n in aliases)
        if not (destroy or fill or inc):continue
        ops=row["ops"]
        for i,o in enumerate(ops):
            if o[0]!="add" or o[4]!=64 or o[1]!=o[2] or not 0<o[3]<=128:continue
            # A load/add/store of the same iterator field, or an in-register
            # induction variable in a function with a proved back edge.
            if i>0 and i+1<len(ops):
                prev,nxt=ops[i-1],ops[i+1]
                if prev[0]=="load" and nxt[0]=="store" and prev[1:5]==nxt[1:5] and prev[1]==o[1] and prev[4]==64 and (inc or prev[2] in (29,32)):
                    evidence.add((t,i,o[3]))
                    continue
            if (destroy or fill) and o[1] not in (29,31,32) and lift.has_back_edge(ops):
                # Require a same-register loop comparison, not an unrelated
                # address-of-field immediate or a prologue adjustment.
                if any(k[0]=="flagreg" and o[1] in (k[2],k[3]) for k in ops[i+1:]):
                    evidence.add((t,i,o[3]))
    strides={size for _,_,size in evidence}
    return (next(iter(strides)),sorted(evidence)) if len(strides)==1 else (None,sorted(evidence))

def overlay(initial,seed,va,stride):
    prov.aligned.initial_values(initial,seed,"aligned_plain")
    base=0x39000000+(seed<<32)
    data=base+0x1000
    words={}
    if va in ERASE:
        # begin <= new_end <= old_end <= capacity.
        end=data+3*stride
        initial[1]=end-2*seed*stride
        words.update({initial[0]:data,initial[0]+8:end,initial[0]+16:data+4*stride})
    else:
        initial[0]=data
        initial[1]=data+2*seed*stride
    # The original allocator or value argument is isolated from the range.
    # For fill, use a distinctive 32-bit value and explicit zero padding;
    # for cJSON, zero initialization avoids invented nested object pointers.
    for off in range(0,((4*stride+7)//8)*8,8):
        words[data+off]=0
    for off in range(0,128,8):
        words[initial[2]+off]=0
    if va==0x1612f44:
        words[initial[2]]=0x12345678 if seed else 0x89abcdef
    return words

def validate(va,seed,stride,case):
    initial,_,_,state,root=case
    data=0x39001000+(seed<<32)
    sp=initial[32]
    stack=lambda p:sp-0x10000<=p<sp
    got=dict(state["got"])
    seeded={a+j for a in got for j in range(8)}
    if state["image_bytes"]:
        return "unexpected_image_data"
    if any(p not in seeded and not stack(p) for p in state["reads"]):
        return "read_outside_explicit_storage"
    writes=dict(state["writes"])
    observed={p for p in writes if not stack(p)}
    if va in ERASE:
        allowed=set(range(initial[0]+8,initial[0]+16))
        allowed.update(range(initial[1],data+3*stride))
        expected=initial[1].to_bytes(8,"little")
        if any(writes.get(initial[0]+8+i)!=b for i,b in enumerate(expected)):
            return "erase_end_mismatch"
    else:
        allowed=set(range(data,data+2*seed*stride))
    if not observed<=allowed:
        return "write_outside_explicit_range"
    if va in FILL:
        span=set(range(data,data+2*seed*stride))
        if observed!=span:
            return "fill_write_set_mismatch"
        expected=(got[initial[2]].to_bytes(8,"little")+bytes(max(0,stride-8)))[:stride]
        if any(writes[data+i]!=expected[i%stride] for i in range(2*seed*stride)):
            return "fill_value_mismatch"
    if va in ITERATORS:
        target,step,_=ITERATORS[va]
        assert step==stride
        bias=root-va
        if state["trace"].count(bias+target)!=2*seed:
            return "iterator_increment_count_mismatch"
    if state["fpsr"]!=0:
        return "unexpected_fp_status"
    return None

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17125 and summary["semantic_models"]==4948
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    prior={int(r["elf_va"],16):r for r in local.read_tsv(a.provenance/"rejected-candidates.tsv")}
    assert len(set(ROOTS))==24 and set(ROOTS)<=set(prior)
    roots=tuple(ITERATORS) if a.iterator_only else ROOTS
    if a.iterator_only:
        assert a.latest is not None
        assert {int(r["elf_va"],16) for r in local.read_tsv(a.latest/"rejected-candidates.tsv")}==set(roots)
        report=json.loads((a.latest/"coverage.json").read_text())
        assert report["elf_sha256"]==lift.SHA and report["considered"]==24 and report["lifted"]==21
        assert (a.latest/"native-cpp-result.txt").read_text().strip()=="42 direct native/compiled C++ fixture cases passed"
    for va in roots:
        assert native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    a.out.mkdir()
    accepted=[];rejected=[];evidence=[];inspection={}
    old=prov.overlay
    try:
        with (a.out/"call-fixtures.txt").open("w") as f:
            f.write("gt403-call-immutable-fixtures-v1\n")
            for va in roots:
                if va not in available:
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason="not_in_exact_closed_graph",diagnostic="{}"))
                    continue
                row=available[va]
                deps=calls.closure(va,available)
                for t in deps:
                    r=available[t]
                    inspection[f"{t:08x}"]={k:r[k] for k in ("size","kind","aliases","words","ops","targets")}
                stride,proof=increment_evidence(va,available)
                if stride is None or uses_global[va] or any(available[t]["kind"] not in ("text","plt") or available[t]["contains_fp"] for t in deps):
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason="unproved_integer_range_stride_or_scope",diagnostic=json.dumps(proof)))
                    continue
                profile="correlated_erase" if va in ERASE else "correlated_fill" if va in FILL else "correlated_destroy"
                def fixture_overlay(initial,seed,p):
                    assert p==profile
                    return overlay(initial,seed,va,stride)
                prov.overlay=fixture_overlay
                cases=[];seeds=[];failure={}
                for seed in (0,1):
                    case,reason,diag,restarts=prov.discover(image,None,profile,va,available,seed)
                    if reason is None:
                        reason=validate(va,seed,stride,case)
                    if reason:
                        failure=dict(seed=seed,reason=reason,diagnostic=diag,discovery_restarts=restarts)
                        break
                    cases.append(case)
                    seeds.append(dict(seed=seed,read_bytes=len(case[3]["reads"]),image_bytes=len(case[3]["image_bytes"]),
                        trace_steps=len(case[3]["trace"])))
                if len(cases)!=2:
                    rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reason=failure["reason"],diagnostic=json.dumps(failure,sort_keys=True)))
                    continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]=""
                for seed,case in enumerate(cases):
                    calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,stride=stride,increment_evidence=proof,seeds=seeds,fde_dependencies=[]))
            f.write(f"end {2*len(accepted):x} 0\n")
    finally:
        prov.overlay=old
    assert len(accepted)+len(rejected)==len(roots)
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reason","diagnostic"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"target-inspection.json").write_text(json.dumps(inspection,indent=2)+"\n")
    (a.out/"recovery-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_rejection_artifact=16410486587,
        source_latest_artifact=16440371301 if a.iterator_only else None,
        considered=len(roots),lifted=len(accepted),native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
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
    for arg in ("elf","catalog","leaf","previous","provenance","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--iterator-only",action="store_true")
    p.add_argument("--latest",type=pathlib.Path)
    generate(p.parse_args())
