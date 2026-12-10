#!/usr/bin/env python3
"""Bulk native/compiled machine lifts for exact, local, finite-FP candidates.

No semantic/ABI promotion. Reuse the existing guarded call emitter and
fixture schema; synthetic memory is a fixture input, not original ELF data.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"calls"))
import lift_calls as calls
import lift
import fp_lift as fp

def read_tsv(path):
    with path.open(newline="",encoding="utf-8") as f:
        return list(csv.DictReader(f,delimiter="\t"))

def seed_words(initial,seed):
    words={}
    for reg in range(9):
        for offset in range(-32,128,8):
            # Both halves are positive normal binary32. Their combined
            # binary64 representation is also positive and normal.
            i=(offset+32)//8
            lo=0x3f000000|((reg*0x85123+i*0x26789+seed*0x100001)&0x7fffff)
            hi=0x3ff00000|((reg*0x12671+i*0x47219+seed*0x32101)&0xfffff)
            words[initial[reg]+offset]=(hi<<32)|lo
    assert len(words)==180
    return words

def seeded_native_case(va,available,seed,diagnostic):
    # Execute the existing native harness with one explicit synthetic
    # initial-memory overlay. The fixture's pre-existing initial-memory
    # qword representation is reused, but these are NOT GOT relocations.
    # Refuse a changed harness anchor rather than silently changing behavior.
    source=inspect.getsource(calls.native_case)
    anchor="    for address,value in got.items():\n"
    assert source.count(anchor)==1
    injected=(
        "    assert len(rows)==1 and not got and immutable_image is None\n"
        "    assert not rows[0]['targets'] and not lift.has_pc_relative(rows[0]['ops'])\n"
        "    got.update(seed_words(initial,seed))\n"
        +anchor
    )
    scope=dict(vars(calls),seed_words=seed_words)
    exec(compile(source.replace(anchor,injected),"<bulk seeded native harness>","exec"),scope)
    return scope["native_case"](va,available,seed,diagnostic=diagnostic)

def generate(elf,catalog,plan,out):
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    plan_summary=json.loads((plan/"bulk-plan-summary.json").read_text())
    assert summary["elf_sha256"]==plan_summary["elf_sha256"]==lift.SHA
    assert summary["unique_modeled_dynamic_starts"]==plan_summary["modeled_starts"]
    native={int(r["elf_va"],16):r for r in read_tsv(catalog/"native-functions.tsv")}
    text,symbols=lift.read_elf(data)
    starts=sorted(symbols)
    candidates=[r for r in read_tsv(plan/"bulk-candidate-queue.tsv")
        if r["priority"] in ("short_straightline","bounded_local_candidate")]
    assert len(candidates)==sum(plan_summary["counts"][k] for k in
        ("short_straightline","bounded_local_candidate"))
    assert len({r["elf_va"] for r in candidates})==len(candidates)
    out.mkdir(parents=True,exist_ok=False)
    available={}
    skipped=[]
    accepted=[]
    def reject(va,row,reason,detail=""):
        skipped.append(dict(elf_va=f"{va:08x}",name=row["name"],reason=reason,detail=detail))
    with (out/"call-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-call-fixtures-v4\n")
        for row in candidates:
            va=int(row["elf_va"],16)
            old=native[va]
            assert old["defined_symbol"]=="1" and not old["machine_lift"] and not old["semantic_model"]
            assert row["extent_status"]=="exact_symbol_extent"
            sizes={size for size,_ in symbols[va]}
            assert len(sizes)==1
            size=sizes.pop()
            i=bisect.bisect_right(starts,va)
            assert 4<=size<=256 and size%4==0 and va%4==0
            assert i==len(starts) or starts[i]>=va+size
            assert text[3]<=va<va+size<=text[3]+text[5]
            off=text[4]+va-text[3]
            words=struct.unpack_from("<"+"I"*(size//4),data,off)
            result,reason=calls.decode_extent(va,words)
            if reason:
                missing=[f"{w:08x}" for w in words if lift.decode(w) is None and fp.decode(w) is None]
                reject(va,row,reason,",".join(missing));continue
            ops,targets=result
            if targets or lift.has_pc_relative(ops) or not any(op[0].startswith("fp_") for op in ops):
                reject(va,row,"outside_local_fp_batch");continue
            cyclic=lift.has_back_edge(ops)
            available[va]=dict(va=va,size=size,words=[f"{w:08x}" for w in words],
                aliases=sorted({n for _,n in symbols[va]}),ops=ops,targets=[],
                kind="text",contains_fp=True,depth=0,contains_internal_loop=cyclic,
                expanded_instruction_bound=calls.BUDGET if cyclic else len(ops),
                fixture_memory="synthetic_normal_fp_qwords")
            cases=[]
            for seed in (0,1):
                diagnostic={}
                fixture,reason=seeded_native_case(va,available,seed,diagnostic)
                if reason:
                    reject(va,row,reason,json.dumps(diagnostic,sort_keys=True));break
                cases.append(fixture)
            if len(cases)!=2:continue
            for seed,fixture in enumerate(cases):
                calls.write_fixture(fixtures,va,seed,fixture)
            accepted.append(va)
        fixtures.write(f"end {2*len(accepted):x} 0\n")
    with (out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=["elf_va","name","reason","detail"],delimiter="\t")
        writer.writeheader();writer.writerows(skipped)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16400432776,
        source_plan_artifact=16399379065,considered=len(candidates),
        lifted=len(accepted),native_cases_passed=2*len(accepted),
        rejection_counts=dict(collections.Counter(r["reason"] for r in skipped)),
        fixture_memory="synthetic qword inputs; not immutable original ELF data",
        classification="candidate_until_compiled_native_trace_and_state_replay_pass",
        semantic_coverage_credit=0)
    assert len(accepted)+len(skipped)==len(candidates)
    accepted.sort()  # The existing compiled runner uses binary-search dispatch.
    if accepted:
        report["closure_functions"]=calls.write_cpp(out,available,accepted)
        (out/"manifest.json").write_text(json.dumps([available[a] for a in accepted],indent=2)+"\n")
        (out/"native-oracle-functions.json").write_text(json.dumps(
            [dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    if not accepted:raise ValueError("no accepted roots; inspect rejection evidence")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","plan","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.catalog,a.plan,a.out)
