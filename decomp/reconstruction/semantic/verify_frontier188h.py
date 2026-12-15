#!/usr/bin/env python3
"""Independent Frontier188h replay and exact disjoint ledger against Catalog188."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import id_container_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16887062494
EVIDENCE_SHA="6305f1204e9fed4d17df5c19b6563568d8cf8a4944474a697b3d5721e0380aaf"
FIXTURES_SHA="276ef81c6837983e70c93fa60d7c0df615d53dcc067bbb9df20e417c0e955d91"
VERDICT_SHA="b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"containers"
    evidence=pinned(folder/"id_container_copy_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"id_container_copy_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"7 distinct roots, 224 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION and not report["rejected"]
    roots={r["va"] for r in report["models"]}
    assert roots==fc.ROOTS and len(report["models"])==7 and roots<=defined-base-set(prior) and not roots&fc.baseline.EXCLUDED and roots<=set(symbols)
    assert set(report["closure_only"])==fc.CLOSURE_ONLY and not fc.CLOSURE_ONLY&(roots|base|set(prior))
    assert len(report["bodies"])==len({r["va"] for r in report["bodies"]})==86
    assert {r["va"] for r in report["bodies"]}-base-set(prior)==roots|fc.CLOSURE_ONLY
    assert len(report["cases"])==224 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert all(r["native_cases"]==32 for r in report["models"])
    assert all(not set(c["trace"])&set(report["dead"]) for c in report["cases"])
    counts={fc.STRING:224,fc.CAS:112,0x15b26f0:64,0x154b5e8:32,0x1525b68:32,0x1604c84:64,0x163615c:32,0x160419c:64}
    assert all(sum(c["trace"].count(v) for c in report["cases"])==n for v,n in counts.items())
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188h-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"id_container_copy.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"id_container_copy_evidence.json").read_bytes()==evidence
        assert (out/"id_container_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"id_container_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"id_container_copy_fixtures.txt")])==verdict
    for v in sorted(roots):
        domain=["actual_original_typed_Id_and_container_pair_copy","distinct_initialized_source_destination","actual_String_retain_null_or_positive_nonoverflowing_count","exact_member_order_memory_and_padding","no_nonempty_copy_allocation_unwind_disposal_or_concurrency"]
        domain.append("initialized_self_linked_empty_tree_header" if v in fc.TREES else "null_storage_empty_typed_vector")
        ledger[v]=dict(elf_va=f"{v:08x}",model="IdContainerCopyModel::Construct",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==68 and len(union)==30923 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union and not fc.CLOSURE_ONLY&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==2176
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==69
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30916,new_roots_this_run=7,new_native_compiled_cases_this_run=224,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
