#!/usr/bin/env python3
"""Targeted retries with independently proven immutable object relocations.

The read-only object's exact STT_OBJECT extent and GLOB_DAT relocation
must be present in the original ELF; no new synthetic globals are allowed.
Tree aliases require identical complete native helper words. Existing
conditional bindings remain explicitly labeled. Prior successful roots are
not retried.
"""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import fde_batch as fde
import provenance_batch as prov
import object_batch as obj
import global_batch as glob
import extra_fp
import extra_integer_simd
import local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16413902490
SOURCE_ARTIFACTS=[16410486587,16411540172,16412659186]

def immutable_slots(image):
    known=obj.objects(image)
    out=dict(known)
    for slot,rels in image.reloc_by_offset.items():
        if slot in out or slot%8 or len(rels)!=1 or image.file_bytes(slot,8) is None:continue
        r=rels[0]
        if r.kind!=1025 or r.addend or not r.symbol:continue
        s=image.symbols[r.symbol]
        size=s["size"];va=s["va"]
        if s["info"]&15!=1 or not 0<s["section"]<len(image.sections) or not 1<=size<=65536:continue
        if not image.sections[s["section"]][2]&2 or image.immutable(va,size) is None:continue
        out[slot]=dict(slot_va=slot,target_va=va,size=size,symbol=s["name"],symbol_index=r.symbol,
            relocation_type=r.kind,addend=r.addend,encoding=r.encoding,mode="immutable_object",seed_values=[])
    return out,set(out)-set(known)

def tree_aliases(available):
    obj.check_helpers(available)
    canonical={tuple(available[v]["words"]):v for v in obj.TREE_HELPERS}
    result={}
    for va,r in available.items():
        if va in obj.TREE_HELPERS or r["kind"]!="eh_frame" or r["targets"]:continue
        original=canonical.get(tuple(r["words"]))
        if original is not None:
            result[va]=dict(va=va,canonical_va=original,size=r["size"],sha256=hashlib.sha256(
                b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])).hexdigest())
    return result

def load_rejected(paths):
    rejected={}
    for path,accepted,considered in zip(paths,(134,105,152),(378,265,170)):
        report=json.loads((path/"coverage.json").read_text())
        assert report["elf_sha256"]==lift.SHA and report["lifted"]==accepted and report["considered"]==considered
        assert (path/"native-cpp-result.txt").read_text().strip()==f"{2*accepted} direct native/compiled C++ fixture cases passed"
        for row in json.loads((path/"manifest.json").read_text()):rejected.pop(row["va"],None)
        for r in local.read_tsv(path/"rejected-candidates.tsv"):rejected[int(r["elf_va"],16)]=r
    assert len(rejected)==252
    return rejected

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17030
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,_=fde.collect(data,a.leaf,a.previous)
    slots,new_slots=immutable_slots(image);aliases=tree_aliases(available)
    record=glob.binding(image,available)
    rejected_before=load_rejected((a.provenance,a.fde,a.objects))
    candidates={}
    for va,r in rejected_before.items():
        assert va in available and not native[va]["machine_lift"] and not native[va]["semantic_model"]
        deps=set(calls.closure(va,available))
        tree=sorted(deps&aliases.keys())
        profiles=[]
        if tree:profiles=["tree_iterator","tree_direct"]
        matched=set()
        for profile,f in json.loads(r["reasons"]).items():
            if f["reason"]!="unproved_image_access":continue
            for address in f["diagnostic"].get("missing",[]):
                bias=lift.CODE_BIAS+(0x100000000 if address>=lift.CODE_BIAS+0x100000000 else 0)
                slot=(address-bias)&~7
                if slot in new_slots:
                    matched.add(slot)
                    if profile not in profiles:profiles.append(profile)
        if profiles:candidates[va]=(tree,sorted(matched),profiles)
    a.out.mkdir()
    print(json.dumps(dict(eligible=len(candidates),new_immutable_slots=len(new_slots),
        identical_tree_aliases=list(aliases.values()),targeted_relocations=sorted({s for _,ss,_ in candidates.values() for s in ss})),indent=2),flush=True)
    accepted=[];failed=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va in sorted(candidates,key=lambda v:(native[v]["scope"] not in prov.PREFERRED,available[v]["size"],v)):
            row=available[va];tree,matched,profiles=candidates[va];failures={}
            for profile in profiles:
                cases=[];seeds=[]
                for seed in (0,1):
                    case,why,diag,n,bindings=obj.discover(image,record if uses_global[va] else None,profile,va,available,seed,slots)
                    if why:
                        failures[profile]=dict(reason=why,diagnostic=diag,discovery_restarts=n);break
                    bias=case[4]-va
                    new_used=[b for b in bindings if b["slot_va"] in new_slots]
                    if profile.startswith("tree_"):
                        if not any(bias+t<=pc<bias+t+available[t]["size"] for t in tree for pc in case[3]["trace"]):
                            failures[profile]=dict(reason="unobserved_new_tree_helper");break
                    elif not new_used:
                        failures[profile]=dict(reason="unobserved_new_immutable_binding");break
                    # Every newly bound read-only object must contribute
                    # actual observed native bytes, not merely a slot read.
                    immutable=dict(case[3]["image_bytes"])
                    if any(not any(bias+b["target_va"]<=at<bias+b["target_va"]+b["size"] for at in immutable) for b in new_used):
                        failures[profile]=dict(reason="no_observed_new_object_bytes");break
                    cases.append(case)
                    seeds.append(dict(seed=seed,discovery_restarts=n,image_bytes=len(immutable),
                        read_bytes=len(case[3]["reads"]),object_bindings=bindings))
                if len(cases)!=2:continue
                row["bulk_fixture_profile"]=profile
                row["conditional_global_binding"]="g_pApp" if uses_global[va] else ""
                for seed,case in enumerate(cases):calls.write_fixture(f,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,global_binding=uses_global[va],seeds=seeds,
                    tree_aliases=tree,previous_blocker_slots=matched,
                    fde_dependencies=sorted(t for t in calls.closure(va,available) if available[t]["kind"]=="eh_frame")))
                break
            else:failed.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        f.write(f"end {2*len(accepted):x} 0\n")
    accepted.sort()
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");w.writeheader();w.writerows(failed)
    used={b["slot_va"]:b for e in evidence for seed in e["seeds"] for b in seed["object_bindings"]}
    (a.out/"object-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    (a.out/"object-slots.json").write_text(json.dumps(list(used.values()),indent=2)+"\n")
    (a.out/"tree-aliases.json").write_text(json.dumps(list(aliases.values()),indent=2)+"\n")
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,source_rejection_artifacts=SOURCE_ARTIFACTS,
        eligible=len(candidates),considered=len(candidates),lifted=len(accepted),
        new_immutable_slots=len(new_slots),tree_candidates=sum(bool(t) for t,_,_ in candidates.values()),
        max_extent=fde.MAX_EXTENT,depth_limit=fde.DEPTH,execution_budget=fde.BUDGET,
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,
        actual_readonly_roots=sum(all(s["image_bytes"] for s in r["seeds"]) for r in evidence),
        conditional_global_roots=sum(r["global_binding"] for r in evidence),
        conditional_object_roots=sum(any(s["object_bindings"] for s in r["seeds"]) for r in evidence),
        synthetic_scalar_roots=sum(any(b["mode"]=="synthetic_scalar" for s in r["seeds"] for b in s["object_bindings"]) for r in evidence),
        distinct_fde_dependencies=len({t for r in evidence for t in r["fde_dependencies"]}),
        profile_counts=dict(collections.Counter(available[v]["bulk_fixture_profile"] for v in accepted)),
        classification="exact_immutable_object_and_identical_tree_helper_candidate_until_compiled_replay")
    assert len(accepted)+len(failed)==len(candidates)
    if accepted:
        result["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","provenance","fde","objects","out"):
        p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
