#!/usr/bin/env python3
"""Revisit exact closed roots with aligned and correlated synthetic inputs.

Only previous rejected roots or roots newly admitted by enlarged structural
bounds are eligible. Synthetic inputs do not assert original object layout,
atomic concurrency, a loader state, or native ABI compatibility.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import extended_batch as ext
import local_fp as local
import extra_fp
import extra_integer_simd
from local_fp import calls,lift

NEW_PROFILES=("aligned_plain","aligned_normal","aligned_fields","aligned_terminal",
              "aligned_nested","aligned_ranges","aligned_small","aligned_scalar")
MAX_EXTENT=4096
DEPTH=24

def initial_values(initial,seed,profile):
    for reg in range(30):initial[reg]&=~15
    if profile=="aligned_small":
        initial[1]=seed
        initial[2]=seed+1
        initial[3]=seed+2
    elif profile=="aligned_scalar":
        initial[2]=seed
        initial[3]=seed+1
        initial[4]=seed+2

def overlay(initial,seed,profile):
    if profile=="aligned_plain":return {}
    if profile in ("aligned_normal","aligned_fields","aligned_terminal","aligned_nested"):
        return ext.seed_overlay(initial,seed,{"aligned_normal":"normal_fp",
            "aligned_fields":"pointer_fields","aligned_terminal":"pointer_terminal",
            "aligned_nested":"pointer_nested"}[profile])
    words={}
    for reg in range(9):
        base=initial[reg]
        if base<0x10000:continue
        # Each object's begin/end/capacity fields share a synthetic range.
        # Seed zero uses an empty range, seed one a short nonempty range.
        ptr=0x32000000+(seed<<32)+reg*0x2000+0x400
        for off in range(-32,128,8):
            value=0
            if profile=="aligned_ranges":
                value=ptr+(8*seed if off in (8,16) else 0)
            elif off in (0,8,16,24):
                value=ptr+(8*seed if off in (8,16) else 0)
            assert base+off not in words
            words[base+off]=value
        for off in range(-32,128,8):
            assert ptr+off not in words
            words[ptr+off]=0
    assert len(words)<=2048
    return words

def make_replay(profile):
    source=inspect.getsource(calls.native_case)
    anchor="    for address,value in got.items():\n"
    # Initial register and memory fixtures are changed together, prior to
    # any instruction. Never patch a native output or retry a failed access
    # with a fabricated value during execution.
    assert source.count(anchor)==1
    injected=(
        "    assert immutable_image is None and not virtual_bytes\n"
        "    initial_values(initial,seed,profile)\n"
        "    extra=overlay(initial,seed,profile)\n"
        "    assert not any(a<b+8 and b<a+8 for a in extra for b in got)\n"
        "    if len(extra)+len(got)>2048:return None,'fixture_overlay_budget'\n"
        "    got.update(extra)\n"
        +anchor)
    scope=dict(vars(calls),initial_values=initial_values,overlay=overlay,profile=profile)
    exec(compile(source.replace(anchor,injected),"<aligned native harness>","exec"),scope)
    return scope["native_case"]

def load_batch(path,artifact,accepted,considered):
    report=json.loads((path/"coverage.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["lifted"]==accepted and report["considered"]==considered
    assert (path/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
    roots={r["va"] for r in json.loads((path/"manifest.json").read_text())}
    rejected={int(r["elf_va"],16):r for r in local.read_tsv(path/"rejected-candidates.tsv")}
    assert len(roots)==accepted and len(rejected)==considered-accepted and not roots&rejected.keys()
    return roots,rejected

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16102
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    accepted_before=set()
    rejected_before={}
    for path,artifact,accepted,considered in ((a.short_first,16401343763,187,1000),
            (a.short_tail,16402038424,168,381),(a.extended,16403481382,272,633),
            (a.integer,16406880273,5,6)):
        roots,rejected=load_batch(path,artifact,accepted,considered)
        assert not roots&accepted_before and not rejected.keys()&accepted_before
        for va in roots:rejected_before.pop(va,None)
        accepted_before.update(roots)
        rejected_before.update(rejected)
    assert len(rejected_before)==833 and len(accepted_before)==632
    assert all(not native[va]["machine_lift"] and not native[va]["semantic_model"] for va in rejected_before)
    assert (a.integer/"micro-result.txt").read_text().strip()=="168 direct native/compiled C++ fixture cases passed"
    extra_integer_simd.self_test()
    extra_fp.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    # Compare structural eligibility under the same decoder, before/after
    # enlarging the extent/depth limits; the dynamic cap stays at 2048.
    base,_,_=calls.collect(data,a.leaf,a.previous)
    calls.MAX_EXTENT=MAX_EXTENT
    calls.DEPTH=DEPTH
    available,_,report=calls.collect(data,a.leaf,a.previous)
    assert set(base)<=set(available)
    def unmodeled(va):
        r=native.get(va)
        return r and r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"] and va not in accepted_before
    retry={va for va,r in rejected_before.items() if va in available and unmodeled(va)}
    assert retry==rejected_before.keys()
    expanded={va for va,row in available.items() if va not in base and row["kind"]=="text" and unmodeled(va)}
    assert not retry&expanded
    preferred={"Tile","TileExtra","WorldTileMap","WorldRenderer","GameLogicComponent","BaseApp","AudioManagerAndroid","Variant","CL_Vec2","CL_Mat3","CL_Mat4"}
    def key(va):
        return (native[va]["scope"] not in preferred,available[va]["size"],va)
    selected=sorted(retry,key=key)+sorted(expanded,key=key)
    assert 1<=a.limit<=2000
    selected=selected[:a.limit]
    a.out.mkdir()
    accepted=[]; rejected=[]
    replay={p:make_replay(p) for p in NEW_PROFILES}
    for p in ext.PROFILES:replay[p]=ext.make_replay(p)
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in selected:
            failures={}
            row=available[va]
            for profile in (NEW_PROFILES if va in retry else NEW_PROFILES+ext.PROFILES):
                fixtures=[]
                for seed in (0,1):
                    diag={}
                    fixture,reason=replay[profile](va,available,seed,diagnostic=diag)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag};break
                    fixtures.append(fixture)
                if len(fixtures)!=2:continue
                row["bulk_fixture_profile"]=profile
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=16405998156,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        source_retry_artifacts=[16401343763,16402038424,16403481382,16406880273],
        eligible=len(retry|expanded),considered=len(selected),lifted=len(accepted),
        retried_considered=sum(va in retry for va in selected),expanded_considered=sum(va in expanded for va in selected),
        retried_lifted=sum(va in retry for va in accepted),expanded_lifted=sum(va in expanded for va in accepted),
        max_extent=MAX_EXTENT,depth_limit=DEPTH,execution_budget=calls.BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        profile_counts=dict(collections.Counter(available[va]["bulk_fixture_profile"] for va in accepted)),
        classification="candidate_until_compiled_native_trace_and_state_replay_pass")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=calls.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[va] for va in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=va,native_cases_passed=2) for va in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","short_first","short_tail","extended","integer","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
