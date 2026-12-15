#!/usr/bin/env python3
"""Independent pinned frontier188f audit; actual original replay, independently compiled C++, exact prior ledger preservation."""
import argparse,json,os,pathlib,subprocess,tempfile,time
import progression_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16877902439
def replay(i):
    path=i/"pair"
    evidence=pinned(path/"progression_copy_evidence.json","cd3988c20e7135064a765edb60339c3fe320fb6cabdad9988f6967ba0d25e993")
    fixtures=pinned(path/"progression_copy_fixtures.txt","0a90c0c7a496d40fc4f090ff6864858e9996934656bda24223940d1ef462cf6a")
    verdict=pinned(path/"compiled-native-result.txt","9f28dcf354d6a5d299e85b805e77fe475f3e678242b9d7875bfd049ae3d7a069")
    assert verdict==b"20 distinct roots, 640 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert not report["rejected"] and {r["va"] for r in report["models"]}==fc.ROOTS and len(report["models"])==20
    assert len(report["bodies"])==len({r["va"] for r in report["bodies"]})==118 and len(report["cases"])==640
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in fc.ROOTS for s in range(32)}
    assert all(r["native_cases"]==32 for r in report["models"])
    expected_counts={fc.STRING:2016,fc.CAS:1296,fc.JSON:576,fc.BASE:576,fc.OPT:544,fc.DATE:1152,fc.IMG:384,fc.GROUP:384,fc.ACTION:128,fc.REQ:608,fc.TAG:384,fc.SPACE:384}
    assert all(sum(c["trace"].count(v) for c in report["cases"])==n for v,n in expected_counts.items())
    assert set(map(int,report["points"]))=={fc.BASE,fc.JSON}
    assert report["path"]==["_ZTIN11ubiservices4JsonE","_ZTIN11ubiservices16RefCountedObjectE"]
    stores=[v+report["points"][str(v)]["store"] for v in (fc.BASE,fc.JSON)]
    assert all([pc for pc in c["trace"] if pc in stores]==stores*c["trace"].count(fc.JSON) for c in report["cases"])
    assert all(not set(c["trace"])&set(report["dead"]) for c in report["cases"])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188f-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        fc.generate(i,out)
        assert (out/"progression_copy_evidence.json").read_bytes()==evidence
        assert (out/"progression_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"progression_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"progression_copy_fixtures.txt")])==verdict
    return fc.ROOTS
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    roots=replay(i)
    assert roots<=defined-base-set(prior) and not roots&fc.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        domain=["actual_original_progression_record_or_pair_copy","distinct_initialized_source_destination","nullable_positive_nonoverflowing_String_and_Json_controls","actual_atomic_snapshot_CAS_exchange","exact_Json_primary_GOT_RTTI_and_ordered_vptr_stores","opaque_Json_node_identity_no_tree_semantics","null_storage_empty_typed_vectors","exact_member_bytes_and_padding","no_nonempty_copy_allocation_unwind_terminal_release_concurrency"]
        new[v]=dict(elf_va=f"{v:08x}",model="ProgressionCopyModel::Construct",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==307 and len(union)==30855 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==9824
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==308
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30835,new_roots_this_run=len(new),new_native_compiled_cases_this_run=640,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
