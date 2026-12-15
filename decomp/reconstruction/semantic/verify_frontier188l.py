#!/usr/bin/env python3
"""Independent Frontier188l null-root destructor and erase replay."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import empty_tree_destructor as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16893230317
EVIDENCE_SHA="5786d44b33b3c3acf97712137624ef6be90ce0cf4465aa0b38e42ea4db2bd672"
FIXTURES_SHA="a1bd3006bf9445b3be1887144c9303396a5f64e0b96afa06540ad5b90f08881c"
VERDICT_SHA="d6b7f21b0455f556929fe9cb81d9ec8a4e61cd4ef41482444d1af725d7ecb8dd"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"tree"
    evidence=pinned(folder/"empty_tree_destructor_evidence.json",EVIDENCE_SHA);fixtures=pinned(folder/"empty_tree_destructor_fixtures.txt",FIXTURES_SHA);verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"16 distinct roots, 512 native/compiled comparisons passed\n"
    report=json.loads(evidence);roots={r["va"] for r in report["models"]}
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_rank_artifact"]==fc.baseline.RANK
    assert roots==fc.ROOTS and len(report["models"])==16 and roots<=defined-base-set(prior) and roots<=set(symbols) and not roots&fc.baseline.EXCLUDED and not report["rejected"] and not report["closure_only"]
    assert all(r["native_cases"]==32 and r["name"]==current[r["va"]]["name"] for r in report["models"])
    bodies={r["va"]:r for r in report["bodies"]};assert len(bodies)==len(report["bodies"])==24 and set(bodies)==set(fc.WRAPPERS)|set(fc.WRAPPERS.values()) and set(bodies)-roots<=base
    assert len(report["cases"])==512 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];obj=fc.OBJ+(seed//2)*8;wrapped=v in fc.WRAPPERS;t=fc.WRAPPERS[v] if wrapped else v;n=fc.SIZES[t]
        assert c["args"]==([obj] if wrapped else [obj,0]) and c["reads"]==(list(range(obj+16,obj+24)) if wrapped else []) and not c["writes"]
        assert c["tls_reads"]==(list(range(0x28,0x30)) if n==220 else [])
        trace=[t+o for o in fc.offsets(n)]
        if wrapped:
            rec,=[e["binding"] for e in bodies[v]["active"]];p=rec["branch_va"]
            assert rec["target_va"]==t
            trace=[v+o for o in range(0,16,4)]+list(range(p,p+16,4))+trace+[v+16,v+20]
            assert c["slot_reads"]==list(range(rec["slot_va"],rec["slot_va"]+8))
        else:assert not c["slot_reads"]
        assert c["trace"]==trace
        assert all(q+e["offset"] not in trace for q in ({v,t}) for e in bodies[q]["inactive"])
    recon=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188l-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(recon/"semantic"/"empty_tree_destructor.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"empty_tree_destructor_evidence.json").read_bytes()==evidence and (out/"empty_tree_destructor_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/"empty_tree_destructor_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"empty_tree_destructor_fixtures.txt")])==verdict
    for v in sorted(roots):
        domain=["actual_original_direct_entry_null_tree_root","initialized_empty_self_linked_header","no_element_access_deallocation_unwind_or_lifetime"]
        domain.append("original_destructor_calls_exact_erase_reads_header_root" if v in fc.WRAPPERS else "independently_entered_erase_null_argument_no_object_access")
        ledger[v]=dict(elf_va=f"{v:08x}",model="EmptyTreeDestructorModel::Destroy" if v in fc.WRAPPERS else "EmptyTreeDestructorModel::Erase",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==131 and len(union)==30986 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==4192
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==132
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30970,new_roots_this_run=16,new_native_compiled_cases_this_run=512,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
