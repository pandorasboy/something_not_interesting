#!/usr/bin/env python3
"""Breadth-first expansion of the closed native dependency graph.

Compare old and new structural bounds before replay. New dynamic roots
must have a genuinely new exact dependency closure, not merely a new name.
All execution is offline and bounded; reject unproved image access.
"""
import argparse,collections,csv,hashlib,json,pathlib
import fde_batch as fde
import provenance_batch as prov
import global_batch as glob
import extra_fp,extra_integer_simd,local_fp as local
from local_fp import calls,lift
from elf_image import Image

CATALOG=16445621643
OLD=(8192,32,8192)
NEW=(16384,48,16384)
PROFILES=("aligned_plain","aligned_ranges","aligned_fields","aligned_terminal","wide_zero","aligned_small")

def bounds(values):
    fde.MAX_EXTENT,fde.DEPTH,fde.BUDGET=values
    calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET=values

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17188
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    bounds(OLD)
    prior,_,_,old_graph=fde.collect(data,a.leaf,a.previous)
    bounds(NEW)
    available,_,uses_global,new_graph=fde.collect(data,a.leaf,a.previous)
    assert prior.keys()<=available.keys()
    for va,row in prior.items():
        new=available[va]
        assert row["words"]==new["words"] and row["targets"]==new["targets"]
    image=Image(data);record=glob.binding(image,available)
    def eligible(v,r):
        n=native.get(v)
        return r["kind"]=="text" and n and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
    candidates=[v for v,r in available.items() if v not in prior and eligible(v,r)]
    candidates.sort(key=lambda v:(native[v]["scope"] not in prov.PREFERRED,available[v]["size"],v))
    assert 1<=a.limit<=1000
    selected=candidates[:a.limit]
    a.out.mkdir()
    (a.out/"global-binding.json").write_text(json.dumps(record,indent=2)+"\n")
    (a.out/"selected-roots.json").write_text(json.dumps(selected)+"\n")
    print(json.dumps(dict(eligible=len(candidates),selected=len(selected),old_graph=old_graph,new_graph=new_graph)),flush=True)
    accepted=[];rejected=[];evidence=[]
    with (a.out/"call-fixtures.txt").open("w") as out:
        out.write("gt403-call-immutable-fixtures-v1\n")
        for va in selected:
            row=available[va];deps=calls.closure(va,available)
            fresh=sorted(set(deps)-prior.keys())
            assert va in fresh
            failures={}
            for profile in PROFILES:
                cases=[];seeds=[]
                for seed in (0,1):
                    fixture,why,diag,restarts=prov.discover(image,record if uses_global[va] else None,profile,va,available,seed)
                    if why is None:
                        initial,_,_,state,root=fixture
                        seeded={p+j for p,_ in state["got"] for j in range(8)}
                        immutable={p for p,_ in state["image_bytes"]}
                        sp=initial[32]
                        if any(p not in seeded and p not in immutable and not sp-0x10000<=p<sp for p in state["reads"]):
                            why="unseeded_nonstack_read"
                        elif len(state["trace"])>NEW[2]:
                            why="trace_budget"
                    if why:
                        failures[profile]=dict(seed=seed,reason=why,diagnostic=diag,restarts=restarts);break
                    cases.append(fixture)
                    seeds.append(dict(seed=seed,trace_steps=len(state["trace"]),read_bytes=len(state["reads"]),image_bytes=len(state["image_bytes"])))
                if len(cases)!=2:continue
                row["bulk_fixture_profile"]=profile;row["conditional_global_binding"]="g_pApp" if uses_global[va] else ""
                for seed,case in enumerate(cases):calls.write_fixture(out,va,seed,case)
                accepted.append(va)
                evidence.append(dict(va=va,profile=profile,seeds=seeds,new_dependency_starts=fresh,
                    fde_dependencies=sorted(v for v in deps if available[v]["kind"]=="eh_frame"),global_binding=uses_global[va]))
                break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=native[va]["name"],reasons=json.dumps(failures,sort_keys=True)))
        out.write(f"end {2*len(accepted):x} 0\n")
    assert len(accepted)+len(rejected)==len(selected)
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");writer.writeheader();writer.writerows(rejected)
    (a.out/"expanded-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        old_bounds=OLD,new_bounds=NEW,eligible=len(candidates),considered=len(selected),lifted=len(accepted),
        native_cases_passed=2*len(accepted),semantic_coverage_credit=0,old_graph=old_graph,new_graph=new_graph)
    if accepted:
        accepted.sort()
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        runner=a.out/"call-runner.cpp"
        source=runner.read_text()
        for old,new in (("trace.size()>=8192","trace.size()>=16384"),("trace_count>8192","trace_count>16384")):
            assert source.count(old)==1;source=source.replace(old,new)
        runner.write_text(source)
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=v,native_cases_passed=2) for v in accepted])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--limit",type=int,default=400)
    generate(p.parse_args())
