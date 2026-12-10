#!/usr/bin/env python3
"""Close direct dependencies across exact non-overlapping .eh_frame extents.

Dynamic symbol roots and non-exported FDE callees are separated. Only
original AArch64 bodies, exact PLT relocations and strictly proven original
image reads are admitted. FDE-only entries are closure dependencies, not
extra modeled defined-dynamic starts.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import json
import pathlib
import struct
import sys
import provenance_batch as prov
import extra_fp
import extra_integer_simd
import global_batch as glob
import local_fp as local
from local_fp import calls,lift
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"indirect"))
import lift_indirect as indirect
from elf_image import Image

CATALOG=16409498703
PROFILES=("aligned_plain","wide_zero","aligned_fields","aligned_terminal","avatar_inline",
          "deque_index","aligned_normal","aligned_small","aligned_nested","aligned_ranges")
MAX_EXTENT=8192
DEPTH=32
BUDGET=8192

def interval_index(intervals):
    rows=sorted(set(intervals))
    starts=[a for a,b in rows]
    prefix=[]
    end=0
    for a,b in rows:
        end=max(end,b);prefix.append(end)
    return rows,starts,prefix

def overlaps(index,lo,hi):
    rows,starts,prefix=index
    i=bisect.bisect_left(starts,hi)-1
    return i>=0 and prefix[i]>lo

def fde_extents(data,text,symbols):
    fdes,stats=indirect.eh_frame_ranges(data,indirect.elf_sections(data))
    by_start=collections.defaultdict(list)
    for r in fdes:by_start[r["start_va"]].append(r)
    symbol_intervals=interval_index((a,a+max(1,size)) for a,entries in symbols.items() for size,_ in entries)
    fde_intervals=interval_index((r["start_va"],r["start_va"]+r["size"]) for r in fdes)
    intervals,starts,prefix=fde_intervals
    exact={};reject=collections.Counter()
    for va,records in sorted(by_start.items()):
        extents={(r["size"],r["pointer_encoding"],r["augmentation"]) for r in records}
        if len(extents)!=1:reject["ambiguous_extent"]+=1;continue
        size,encoding,augmentation=next(iter(extents))
        if not(4<=size<=MAX_EXTENT and size%4==0 and va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):
            reject["outside_exact_bounded_text"]+=1;continue
        if overlaps(symbol_intervals,va,va+size):
            reject["overlaps_dynamic_symbol"]+=1;continue
        i=bisect.bisect_left(starts,va)
        # This start has exactly one distinct extent. No other unwind
        # range may overlap either side, including ranges outside .text.
        if i and prefix[i-1]>va or i+1<len(starts) and starts[i+1]<va+size:
            reject["overlaps_other_fde"]+=1;continue
        assert intervals[i]==(va,va+size)
        exact[va]=dict(start_va=va,size=size,pointer_encoding=encoding,augmentation=augmentation,
                       fde_records=len(records))
    return exact,dict(stats,unique_fde_starts=len(by_start),exact_nonexported_extents=len(exact),rejected=dict(reject))

def decode_body(data,text,va,size,kind,aliases):
    off=text[4]+va-text[3]
    raw=data[off:off+size]
    words=struct.unpack("<"+"I"*(size//4),raw)
    result,reason=calls.decode_extent(va,words)
    if reason:return None,reason
    ops,targets=result
    return dict(va=va,size=size,words=[f"{w:08x}" for w in words],aliases=aliases,
        ops=ops,targets=sorted(targets),kind=kind,contains_fp=any(o[0].startswith("fp_") for o in ops)),None

def collect(data,leaf,previous):
    calls.MAX_EXTENT=MAX_EXTENT;calls.DEPTH=DEPTH;calls.BUDGET=BUDGET
    base,_,base_report=calls.collect(data,leaf,previous)
    text,symbols=lift.read_elf(data)
    fdes,fde_report=fde_extents(data,text,symbols)
    starts=sorted(symbols)
    pending={};rejected=collections.Counter()
    for i,va in enumerate(starts):
        if va in base:continue
        sizes={s for s,_ in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if not(4<=size<=MAX_EXTENT and size%4==0 and va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
        if i+1<len(starts) and starts[i+1]<va+size:continue
        row,reason=decode_body(data,text,va,size,"text",sorted({n for _,n in symbols[va]}))
        if reason:rejected["dynamic_"+reason]+=1;continue
        pending[va]=row
    for va,e in fdes.items():
        assert va not in base and va not in pending
        row,reason=decode_body(data,text,va,e["size"],"eh_frame",[])
        if reason:rejected["fde_"+reason]+=1;continue
        row["fde_evidence"]=e
        pending[va]=row
    stubs,_=calls.resolved_plt(data)
    for va,row in stubs.items():
        if va not in base:
            assert va not in pending
            pending[va]=row
    decoded_fdes=sum(r["kind"]=="eh_frame" for r in pending.values())
    available=dict(base)
    remaining={va:set(r["targets"])-available.keys() for va,r in pending.items()}
    reverse=collections.defaultdict(list)
    for va,targets in remaining.items():
        for target in targets:reverse[target].append(va)
    ready=collections.deque(sorted(va for va,t in remaining.items() if not t))
    while ready:
        va=ready.popleft()
        if va not in pending:continue
        row=pending.pop(va)
        targets=row["targets"]
        assert all(t in available for t in targets)
        depth=1+max(available[t]["depth"] for t in targets) if targets else 0
        cyclic=lift.has_back_edge(row["ops"]) or any(available[t]["contains_internal_loop"] for t in targets)
        bound=BUDGET if cyclic else len(row["ops"])+sum(available[o[3]]["expanded_instruction_bound"]
            for o in row["ops"] if o[0] in ("call","tail","plt_jump"))
        if depth>DEPTH or bound>BUDGET:
            rejected["expanded_depth_or_budget"]+=1;continue
        row.update(depth=depth,expanded_instruction_bound=bound,contains_internal_loop=cyclic,
            contains_fp=row.get("contains_fp",False) or any(available[t]["contains_fp"] for t in targets))
        available[va]=row
        for caller in reverse[va]:
            if caller not in pending:continue
            remaining[caller].remove(va)
            if not remaining[caller]:ready.append(caller)
    new=set(available)-set(base)
    assert all(available[a]==r for a,r in base.items())
    uses_fde={};uses_global={}
    for va,row in sorted(available.items(),key=lambda p:p[1]["depth"]):
        uses_fde[va]=row["kind"]=="eh_frame" or any(uses_fde[t] for t in row["targets"])
        uses_global[va]=va in glob.HELPERS or any(uses_global[t] for t in row["targets"])
    assert all(uses_fde[a] for a in new)
    report=dict(fde_extent_report=fde_report,decoded_fde_bodies=decoded_fdes,
        closed_fde_bodies=sum(available[a]["kind"]=="eh_frame" for a in new),
        new_closed_dynamic_bodies=sum(available[a]["kind"]=="text" for a in new),
        new_closed_plt_bodies=sum(available[a]["kind"]=="plt" for a in new),
        unresolved_pending=len(pending),decode_or_bound_rejections=dict(rejected))
    return available,new,uses_global,report

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16762
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,new,uses_global,graph=collect(data,a.leaf,a.previous)
    global_record=glob.binding(image,available)
    eligible=[va for va in new if available[va]["kind"]=="text" and va in native and native[va]["defined_symbol"]=="1"
              and not native[va]["machine_lift"] and not native[va]["semantic_model"]]
    eligible.sort(key=lambda va:(native[va]["scope"] not in prov.PREFERRED,available[va]["size"],va))
    assert 1<=a.limit<=2000
    selected=eligible[:a.limit]
    a.out.mkdir()
    print(json.dumps(dict(graph=graph,eligible=len(eligible),selected=len(selected)),indent=2),flush=True)
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in selected:
            row=available[va];failures={}
            record=global_record if uses_global[va] else None
            for profile in PROFILES:
                fixtures=[];attempts=[]
                for seed in (0,1):
                    fixture,reason,diag,n=prov.discover(image,record,profile,va,available,seed)
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag,"discovery_restarts":n};break
                    fixtures.append(fixture);attempts.append(n)
                if len(fixtures)!=2:continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if record else ""
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,profile=profile,global_binding=bool(record),
                    fde_dependencies=sorted(t for t in calls.closure(va,available) if available[t]["kind"]=="eh_frame"),
                    seeds=[dict(seed=seed,discovery_restarts=attempts[seed],image_bytes=len(fixture[3]["image_bytes"]),
                                read_bytes=len(fixture[3]["reads"])) for seed,fixture in enumerate(fixtures)]))
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t")
        w.writeheader();w.writerows(rejected)
    (a.out/"fde-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(global_record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        eligible=len(eligible),considered=len(selected),lifted=len(accepted),
        max_extent=MAX_EXTENT,depth_limit=DEPTH,execution_budget=BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        distinct_fde_dependencies=len({va for r in evidence for va in r["fde_dependencies"]}),
        profile_counts=dict(collections.Counter(available[va]["bulk_fixture_profile"] for va in accepted)),
        graph=graph,classification="exact_fde_closure_candidate_until_compiled_full_state_trace_read_write_replay")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[va] for va in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=va,native_cases_passed=2) for va in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
