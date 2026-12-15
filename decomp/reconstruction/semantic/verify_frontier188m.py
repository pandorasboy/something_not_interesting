#!/usr/bin/env python3
"""Independent Frontier188m empty-range copy replay and exact disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import empty_copy_wrappers as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16892187234
EVIDENCE_SHA="3bfacff7187eca925e693ce6792370b196be98b4c10f4e735016e9dd29387331"
FIXTURES_SHA="56082289275080120aab0af9d3c25e56def937b006384107b9c6228e0f19dfff"
VERDICT_SHA="4140c88fd85f51d95871f081f54d64e8e7d6a841b555ecc20c68626640b96a5b"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"copies"
    evidence=pinned(folder/"empty_copy_wrappers_evidence.json",EVIDENCE_SHA);fixtures=pinned(folder/"empty_copy_wrappers_fixtures.txt",FIXTURES_SHA);verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"12 distinct roots, 384 native/compiled comparisons passed\n"
    report=json.loads(evidence);roots={r["va"] for r in report["models"]}
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_rank_artifact"]==fc.baseline.RANK
    assert roots==fc.ROOTS and len(report["models"])==12 and roots<=defined-base-set(prior) and roots<=set(symbols) and not roots&fc.baseline.EXCLUDED and not report["rejected"] and not report["closure_only"]
    assert all(r["native_cases"]==32 and r["name"]==current[r["va"]]["name"] for r in report["models"])
    bodies={r["va"]:r for r in report["bodies"]};assert len(bodies)==len(report["bodies"])==12 and set(bodies)==roots
    assert len(report["cases"])==384 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];mode=seed//2;stride=fc.STRIDES[v];wrapped=v in fc.WRAPPERS;t=fc.WRAPPERS.get(v,v);n=fc.SIZES[t]
        first=(0,fc.SRC,fc.SRC+stride,fc.SRC+2*stride)[mode%4]
        dest=(0,fc.DST,fc.DST+stride,fc.DST+2*stride)[mode//4]
        assert c["args"]==[first,first,dest] and c["result"]==dest and not c["reads"] and not c["writes"]
        assert c["tls_reads"]==(list(range(0x28,0x30)) if n==296 else [])
        trace=[t+o for o in fc.offsets(n)]
        if wrapped:
            e,=bodies[v]["active"];rec=e["binding"];p=rec["branch_va"];call=e["offset"]
            assert rec["target_va"]==t and call in (36,40)
            trace=[v+o for o in range(0,call+4,4)]+list(range(p,p+16,4))+trace+[v+o for o in range(call+4,call+16,4)]
            assert c["slot_reads"]==list(range(rec["slot_va"],rec["slot_va"]+8))
        else:assert not c["slot_reads"] and not bodies[v]["active"]
        assert c["trace"]==trace
        assert all(q+e["offset"] not in trace for q in ({v,t}) for e in bodies[q]["inactive"])
    recon=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188m-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(recon/"semantic"/"empty_copy_wrappers.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"empty_copy_wrappers_evidence.json").read_bytes()==evidence and (out/"empty_copy_wrappers_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/"empty_copy_wrappers_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"empty_copy_wrappers_fixtures.txt")])==verdict
    for v in sorted(roots):
        domain=["actual_original_direct_entry_equal_input_iterators","null_or_aligned_synthetic_storage","returned_output_pointer_exact","no_external_object_reads_writes","no_element_construction_assignment_allocation_unwind_or_nonempty_copy"]
        domain.append("original_wrapper_executes_exact_typed_copy_target" if v in fc.WRAPPERS else "independently_entered_underlying_copy")
        ledger[v]=dict(elf_va=f"{v:08x}",model="EmptyRangeCopyModel::Copy",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==143 and len(union)==30998 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==4576
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==144
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30986,new_roots_this_run=12,new_native_compiled_cases_this_run=384,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
