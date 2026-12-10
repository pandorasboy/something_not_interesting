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

from closed_batch import seed_overlay as previous_overlay

OLD_PROFILES=("ordinary","normal_fp","pointer_fields","pointer_first")
NEW_PROFILES=("pointer_terminal","pointer_nested","pointer_wide")
PROFILES=OLD_PROFILES+NEW_PROFILES
LIMIT=1000

def seed_overlay(initial,seed,profile):
    if profile in OLD_PROFILES[1:]:
        return previous_overlay(initial,seed,profile)
    assert profile in NEW_PROFILES
    words=local.seed_words(initial,seed)
    if profile=="pointer_wide":
        for reg in range(9):
            for offset in range(128,256,8):
                words[initial[reg]+offset]=0x3ff000003f000000 | ((reg+1)*97+offset+seed)
    for i,(address,value) in enumerate(sorted(words.items())):
        pointer=0x30000000+(seed<<32)+i*0x1000+0x100
        words[address]=pointer
        for j in range(4):
            at=pointer+j*8
            assert at not in words
            if profile=="pointer_nested":
                child=pointer+0x100+j*0x20
                words[at]=child
                assert child not in words
                words[child]=0
            elif profile=="pointer_terminal":
                words[at]=0
            else:
                words[at]=value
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
        "    if len(got)+len(overlay)>2048: return None,'fixture_overlay_budget'\n"
        "    got.update(overlay)\n"
        +anchor
    )
    scope=dict(vars(calls),seed_overlay=seed_overlay,profile=profile)
    exec(compile(source.replace(anchor,injected),"<incremental native harness>","exec"),scope)
    return scope["native_case"]

def generate(elf,catalog,leaf,previous,short_first,short_tail,out,limit):
    assert 1<=limit<=LIMIT
    data=elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA
    assert summary["unique_modeled_dynamic_starts"]==15819
    assert summary["bulk_closed_models"]==355
    native={int(r["elf_va"],16):r for r in local.read_tsv(catalog/"native-functions.tsv")}
    available,_,closure_report=calls.collect(data,leaf,previous)
    retry=set()
    prior_considered=set()
    for artifact,offset,considered,accepted in ((short_first,0,1000,187),(short_tail,1000,381,168)):
        report=json.loads((artifact/"coverage.json").read_text())
        assert report["elf_sha256"]==lift.SHA
        assert report["source_catalog_artifact"]==16402271960
        assert report.get("batch_offset",0)==offset and report["considered"]==considered and report["lifted"]==accepted
        assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
        roots={r["va"] for r in json.loads((artifact/"manifest.json").read_text())}
        rejected=local.read_tsv(artifact/"rejected-candidates.tsv")
        failed={int(r["elf_va"],16) for r in rejected}
        assert len(roots)==accepted and len(failed)==len(rejected)==considered-accepted
        assert not roots&failed and not (roots|failed)&prior_considered
        prior_considered.update(roots|failed)
        for row in rejected:
            if json.loads(row["reasons"])["pointer_fields"]["reason"]=="non_modelable_address_or_code_data":
                retry.add(int(row["elf_va"],16))
    assert len(prior_considered)==1381 and len(retry)==555
    eligible=[]
    for va,row in available.items():
        entry=native.get(va)
        if not entry or entry["defined_symbol"]!="1" or entry["machine_lift"] or entry["semantic_model"]:
            continue
        if row["kind"]!="text" or not (va in retry or 256<row["size"]<=calls.MAX_EXTENT):
            continue
        # The old pipeline already proved these dependencies structurally
        # closed. Exclude pure non-FP leaves to avoid duplicate leaf work.
        if not row["targets"] and not row["contains_fp"]:
            continue
        # Each admitted closure retains the old explicit PLT local-binding
        # assumption, and no unknown indirect target is introduced.
        eligible.append(va)
    assert retry<=set(eligible), "previous memory failures lost eligibility"
    assert not (set(eligible)&prior_considered)-retry
    preferred={"Tile","TileExtra","WorldTileMap","WorldRenderer","GameLogicComponent","BaseApp","AudioManagerAndroid","Variant","CL_Vec2"}
    eligible.sort(key=lambda a:(a not in retry,native[a]["scope"] not in preferred,available[a]["size"],a))
    selected=eligible[:limit]
    assert selected
    out.mkdir(parents=True,exist_ok=False)
    accepted=[]
    rejected=[]
    replay={p:make_replay(p) for p in PROFILES}
    with (out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in selected:
            row=available[va]
            failures={}
            for profile in (NEW_PROFILES if va in retry else PROFILES):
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
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16403815216,
        source_short_artifacts=[16401343763,16402038424],
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        eligible=len(eligible),considered=len(selected),lifted=len(accepted),
        retried_memory_failures=sum(a in retry for a in selected),
        larger_roots_considered=sum(a not in retry for a in selected),
        retried_memory_lifted=sum(a in retry for a in accepted),
        larger_roots_lifted=sum(a not in retry for a in accepted),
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
    for arg in ("elf","catalog","leaf","previous","short_first","short_tail","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=LIMIT)
    a=p.parse_args()
    generate(a.elf,a.catalog,a.leaf,a.previous,a.short_first,a.short_tail,a.out,a.limit)
