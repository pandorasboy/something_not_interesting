#!/usr/bin/env python3
"""Propagate exact relocation-proven indirect calls through the closed graph.

Uses exact dynamic-symbol or non-overlapping FDE extents, never guessed
indirect targets. Every relocation slot is read and protected in each native
fixture; actual image reads, trace, full register/flag state and writes are
independently compared with the compiled instruction models.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import fde_batch as fde
import provenance_batch as prov
import object_batch as obj
import global_batch as glob
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image
import lift_indirect as indirect

CATALOG=16410979521
CALL_KINDS={"call","tail","plt_jump","indirect_call","indirect_tail"}
PROFILES=("aligned_plain","wide_zero","aligned_fields","aligned_terminal","aligned_nested",
          "aligned_ranges","aligned_small","avatar_inline","tree_iterator","aligned_normal")

def discover_factory():
    # Same checked image read harness; only permit existing exact indirect
    # binding overlays already created and protected by native_case itself.
    source=inspect.getsource(obj.replay)
    old="assert immutable_image is None and not virtual_bytes"
    assert source.count(old)==1
    scope=dict(vars(obj))
    exec(compile(source.replace(old,"assert immutable_image is None"),"<indirect replay adapter>","exec"),scope)
    exec(compile(inspect.getsource(obj.discover),"<indirect discovery adapter>","exec"),scope)
    return scope["discover"]

def collect(data,leaf,previous,image):
    base,_,_,base_report=fde.collect(data,leaf,previous)
    text,symbols=lift.read_elf(data)
    extents,_=fde.fde_extents(data,text,symbols)
    exact_starts=set(symbols)|set(extents)
    slots=indirect.slots_for(image,exact_starts)
    pending={};rejected=collections.Counter()
    def candidate(va,size,kind,aliases,extent=None):
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(size//4),data,off)
        if any(w&0xfffffc1f in (0xd61f0000,0xd63f0000) for w in words):
            row,reason=indirect.decode_root(va,words,slots,base,allow_unclosed=True,symbol_starts=exact_starts)
            if reason:
                rejected["indirect_"+reason]+=1;return
            row.update(va=va,size=size,words=[f"{w:08x}" for w in words],aliases=aliases,kind=kind)
        else:
            row,reason=fde.decode_body(data,text,va,size,kind,aliases)
            if reason:
                rejected["direct_"+reason]+=1;return
        if extent is not None:row["fde_evidence"]=extent
        pending[va]=row
    ordered=sorted(symbols)
    for i,va in enumerate(ordered):
        if va in base:continue
        sizes={s for s,_ in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if not(4<=size<=fde.MAX_EXTENT and size%4==0 and va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
        if i+1<len(ordered) and ordered[i+1]<va+size:continue
        candidate(va,size,"text",sorted({n for _,n in symbols[va]}))
    for va,extent in extents.items():
        if va not in base:candidate(va,extent["size"],"eh_frame",[],extent)
    stubs,_=calls.resolved_plt(data)
    for va,row in stubs.items():
        if va not in base:
            assert va not in pending
            pending[va]=row
    decoded_indirect=sum(bool(r.get("indirect_sites")) for r in pending.values())
    available=dict(base)
    remaining={va:set(r["targets"])-available.keys() for va,r in pending.items()}
    reverse=collections.defaultdict(list)
    for va,targets in remaining.items():
        for target in targets:reverse[target].append(va)
    ready=collections.deque(sorted(va for va,r in remaining.items() if not r))
    while ready:
        va=ready.popleft()
        if va not in pending:continue
        row=pending.pop(va);targets=row["targets"]
        assert all(t in available for t in targets)
        depth=1+max(available[t]["depth"] for t in targets) if targets else 0
        cyclic=lift.has_back_edge(row["ops"]) or any(available[t]["contains_internal_loop"] for t in targets)
        bound=fde.BUDGET if cyclic else len(row["ops"])+sum(
            available[o[3]]["expanded_instruction_bound"] for o in row["ops"] if o[0] in CALL_KINDS)
        if depth>fde.DEPTH or bound>fde.BUDGET:
            rejected["expanded_depth_or_budget"]+=1;continue
        row.update(depth=depth,expanded_instruction_bound=bound,contains_internal_loop=cyclic,
                   contains_fp=any(o[0].startswith("fp_") for o in row["ops"]) or any(available[t]["contains_fp"] for t in targets))
        available[va]=row
        for caller in reverse[va]:
            if caller not in pending:continue
            remaining[caller].remove(va)
            if not remaining[caller]:ready.append(caller)
    new=set(available)-set(base)
    uses_indirect={};uses_global={}
    for va,row in sorted(available.items(),key=lambda p:p[1]["depth"]):
        uses_indirect[va]=bool(row.get("indirect_sites")) or any(uses_indirect[t] for t in row["targets"])
        uses_global[va]=va in glob.HELPERS or any(uses_global[t] for t in row["targets"])
    assert all(uses_indirect[a] for a in new)
    assert all(available[a]==r for a,r in base.items())
    report=dict(exact_relocation_slots=len(slots),decoded_indirect_bodies=decoded_indirect,
        closed_indirect_bodies=sum(bool(available[a].get("indirect_sites")) for a in new),
        newly_closed_dynamic=sum(available[a]["kind"]=="text" for a in new),
        newly_closed_fde=sum(available[a]["kind"]=="eh_frame" for a in new),
        newly_closed_plt=sum(available[a]["kind"]=="plt" for a in new),
        unresolved_pending=len(pending),rejected=dict(rejected))
    return available,new,uses_global,report

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16867
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,new,uses_global,graph=collect(data,a.leaf,a.previous,image)
    record=glob.binding(image,available)
    selected=sorted((va for va in new if available[va]["kind"]=="text" and va in native
        and native[va]["defined_symbol"]=="1" and not native[va]["machine_lift"] and not native[va]["semantic_model"]),
        key=lambda va:(native[va]["scope"] not in prov.PREFERRED,available[va]["size"],va))
    assert 1<=a.limit<=2000
    eligible=len(selected);selected=selected[:a.limit]
    a.out.mkdir()
    print(json.dumps(dict(graph=graph,eligible=eligible,selected=len(selected)),indent=2),flush=True)
    discover=discover_factory()
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in selected:
            row=available[va];failures={};deps=calls.closure(va,available)
            ind=sorted(t for t in deps if available[t].get("indirect_sites"))
            assert ind
            for profile in PROFILES:
                fixtures=[];seeds=[]
                for seed in (0,1):
                    fixture,reason,diag,n,bindings=discover(image,record if uses_global[va] else None,
                        profile,va,available,seed,{})
                    if reason:
                        failures[profile]={"reason":reason,"diagnostic":diag,"discovery_restarts":n};break
                    assert not bindings
                    fixtures.append(fixture)
                    seeds.append(dict(seed=seed,discovery_restarts=n,image_bytes=len(fixture[3]["image_bytes"]),
                                      read_bytes=len(fixture[3]["reads"])))
                if len(fixtures)!=2:continue
                # At least one actual indirect transfer in both cases.
                bias=lift.CODE_BIAS
                sites={t+4*i for t in ind for i,o in enumerate(available[t]["ops"]) if o[0] in ("indirect_call","indirect_tail")}
                if not all(any(pc-bias-(seed<<32) in sites for pc in case[3]["trace"])
                           for seed,case in enumerate(fixtures)):
                    failures[profile]={"reason":"no_executed_indirect_site","diagnostic":{}};continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if uses_global[va] else ""
                for seed,fixture in enumerate(fixtures):calls.write_fixture(f,va,seed,fixture)
                evidence.append(dict(va=va,profile=profile,global_binding=uses_global[va],seeds=seeds,
                    indirect_dependencies=ind,fde_dependencies=sorted(t for t in deps if available[t]["kind"]=="eh_frame")))
                accepted.append(va);break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"indirect-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,eligible=eligible,considered=len(selected),lifted=len(accepted),
        max_extent=fde.MAX_EXTENT,depth_limit=fde.DEPTH,execution_budget=fde.BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,graph=graph,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        distinct_indirect_dependencies=len({t for r in evidence for t in r["indirect_dependencies"]}),
        distinct_fde_dependencies=len({t for r in evidence for t in r["fde_dependencies"]}),
        profile_counts=dict(collections.Counter(available[v]["bulk_fixture_profile"] for v in accepted)),
        classification="exact_indirect_dependency_candidate_until_compiled_full_state_trace_read_write_replay")
    assert len(accepted)+len(rejected)==len(selected)
    if accepted:
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
