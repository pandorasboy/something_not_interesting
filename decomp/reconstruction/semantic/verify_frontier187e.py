#!/usr/bin/env python3
"""Independent array teardown and actual JsonWriter/FlumeLog ownership replay."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import array_teardown as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16857296133
EVIDENCE="cf704c2db88033a3573d24874d610e4006078c587aa94ca6cd9c60f22f0ad43f"
FIXTURES="d68371d0cdfe2da8002558e49fc783d46706c9fcee3c9571c93a638756d7df64"
VERDICT="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
ROOTS=set(rm.ROOTS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"array_teardown_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"array_teardown_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"6 distinct roots, 192 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"]
    expected={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==rm.GROUP for m in g["members"]}-base-set(prior)
    assert set(rm.ARRAYS)==expected and ROOTS==set(report["models"])=={int(v) for v in report["records"]}
    assert len(report["models"])==6 and len(report["cases"])==192 and sum(bool(c["events"]) for c in report["cases"])==96
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in ROOTS for s in range(32)}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.bs.digest(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187e-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"array_teardown_evidence.json").read_bytes()==evidence
        assert (out/"array_teardown_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"array_teardown_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"array_teardown_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v in defined and v not in base and v not in prior and v not in rm.baseline.EXCLUDED
        objects=["initialized_null_or_bounded_array_with_exact_count_and_offset_header","original_reference_clear_and_count_loop","original_ArrayHeader_and_freeMemory_reference_clear","exact_recovered_allocation_base_and_source_arguments","normal_return_no_real_heap_release_or_unwind"]
        if v in (rm.WRITER,rm.FLUME):
            assert report["descriptor"]["writer"]["source"]==rm.SOURCE
            objects+=["original_JsonWriter_vptr_and_Json_nonterminal_member_teardown"]
        if v==rm.FLUME:objects+=["original_String_member_release_before_JsonWriter"]
        new[v]=dict(elf_va=f"{v:08x}",model="ArrayTeardownModel::"+("DestroyWriter" if v==rm.WRITER else "DestroyFlume" if v==rm.FLUME else "DeleteArray"),native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(["synthetic_defined_EalMemFree:_Z10EalMemFreePv"]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==81 and len(union)==30629 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2592
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==82
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30623,new_roots_this_run=len(new),new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
