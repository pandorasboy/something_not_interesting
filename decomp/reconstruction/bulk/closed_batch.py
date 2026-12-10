#!/usr/bin/env python3
"""Incremental exact-body replay of previously unmodeled closed roots.

Reuse the existing call graph, decoder, C++ emitter and native oracle.
Synthetic memory profiles are test inputs, never recovered object layouts.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib

import local_fp as local
from local_fp import calls, lift

PROFILES=("ordinary","normal_fp","pointer_fields","pointer_first")
LIMIT=1000

def seed_overlay(initial,seed,profile):
    assert profile in PROFILES[1:]
    words=local.seed_words(initial,seed)
    if profile=="normal_fp":
        return words
    for i,(address,value) in enumerate(sorted(words.items())):
        if profile=="pointer_first" and not any(address==initial[r]+offset
                for r in range(9) for offset in (0,8)):
            continue
        pointer=0x30000000+(seed<<32)+i*0x1000+0x100
        words[address]=pointer
        # Separate mapped pointees, with normal FP data and ample surrounding
        # synthetic background. Never interpret these as original objects.
        for j in range(4):
            assert pointer+j*8 not in words
            words[pointer+j*8]=value
    assert len(words)<=2048
    return words

def make_replay(profile):
    if profile=="ordinary":
        return calls.native_case
    source=inspect.getsource(calls.native_case)
    anchor="    for address,value in got.items():\n"
    assert source.count(anchor)==1
    injected=(
        "    assert immutable_image is None and not virtual_bytes\n"
        "    overlay=seed_overlay(initial,seed,profile)\n"
        "    assert not any(a<b+8 and b<a+8 for a in overlay for b in got)\n"
        "    got.update(overlay)\n"
        +anchor
    )
    scope=dict(vars(calls),seed_overlay=seed_overlay,profile=profile)
    exec(compile(source.replace(anchor,injected),"<incremental native harness>","exec"),scope)
    return scope["native_case"]

def generate(elf,catalog,leaf,previous,out,limit,offset=0):
    assert 1<=limit<=LIMIT
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA
    assert summary["unique_modeled_dynamic_starts"]==15464
    native={int(r["elf_va"],16):r for r in local.read_tsv(catalog/"native-functions.tsv")}
    available,_,closure_report=calls.collect(data,leaf,previous)
    eligible=[]
    for va,row in available.items():
        entry=native.get(va)
        if not entry or entry["defined_symbol"]!="1" or entry["machine_lift"] or entry["semantic_model"]:
            continue
        if row["kind"]!="text" or row["size"]>256:
            continue
        # The old pipeline already proved these dependencies structurally
        # closed. Exclude pure non-FP leaves to avoid duplicate leaf work.
        if not row["targets"] and not row["contains_fp"]:
            continue
        # Each admitted closure retains the old explicit PLT local-binding
        # assumption, and no unknown indirect target is introduced.
        eligible.append(va)
    eligible.sort(key=lambda a:(available[a]["size"],a))
    assert 0<=offset<len(eligible)
    selected=eligible[offset:offset+limit]
    out.mkdir(parents=True,exist_ok=False)
    accepted=[]
    rejected=[]
    replay={p:make_replay(p) for p in PROFILES}
    with (out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in selected:
            row=available[va]
            failures={}
            for profile in PROFILES:
                fixtures=[]
                for seed in (0,1):
                    diagnostic={}
                    fixture,reason=replay[profile](va,available,seed,diagnostic=diagnostic)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diagnostic}
                        break
                    fixtures.append(fixture)
                if len(fixtures)!=2:
                    continue
                row["bulk_fixture_profile"]=profile
                for seed,fixture in enumerate(fixtures):
                    calls.write_fixture(f,va,seed,fixture)
                accepted.append(va)
                break
            else:
                rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],
                    reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        writer.writeheader();writer.writerows(rejected)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16402271960,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        eligible=len(eligible),batch_offset=offset,considered=len(selected),lifted=len(accepted),
        native_cases_passed=2*len(accepted),
        profile_counts=dict(collections.Counter(available[a]["bulk_fixture_profile"] for a in accepted)),
        semantic_coverage_credit=0,
        classification="candidate_until_compiled_native_trace_and_state_replay_pass",
        exclusions=["original object layout","ABI","external imports","unknown indirect calls","actual ELF data equivalence"])
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        report["closure_functions"]=calls.write_cpp(out,available,accepted)
        (out/"manifest.json").write_text(json.dumps([available[a] for a in accepted],indent=2)+"\n")
        (out/"native-oracle-functions.json").write_text(json.dumps(
            [dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)
    if not accepted:
        raise ValueError("no complete candidates; preserved rejection report")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=LIMIT)
    p.add_argument("--offset",type=int,default=0)
    a=p.parse_args()
    generate(a.elf,a.catalog,a.leaf,a.previous,a.out,a.limit,a.offset)
