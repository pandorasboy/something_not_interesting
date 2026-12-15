#!/usr/bin/env python3
"""Independent concurrent frontier188d/e replay, C++ comparison and exact ledger union."""
import argparse,concurrent.futures,json,os,pathlib,subprocess,sys,tempfile,time
import empty_container_copy as ec
import id_result_pair_copy as ip
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACTS=(16875421668,16877780907)
SPEC=(
    (ec,"containers","empty_container_copy","f9eb2500bad677b2953cf157594b8b856f4175418c0e4d1f2bcb1b9f02807215","fca8ff42a7b7733b2b0133696ac8cf0caa36d0f5d48f7571cab80f05d48bdfe9","d6b7f21b0455f556929fe9cb81d9ec8a4e61cd4ef41482444d1af725d7ecb8dd",16,512,115),
    (ip,"ids","id_result_pair_copy","1feba174e1dcbaa1b7f86e9eaaac01b8ba87cfa23644832c1d21ea1168338ad8","21a659f3380da9565976034105d2664b7b0fd8ced80e91b277bfc36eb50528d3","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512",5,160,23),
)
def replay(i,spec):
    fc,folder,name,eh,fh,vh,n,cases,bodies=spec
    path=i/folder
    evidence=pinned(path/(name+"_evidence.json"),eh)
    fixtures=pinned(path/(name+"_fixtures.txt"),fh)
    verdict=pinned(path/"compiled-native-result.txt",vh)
    assert verdict==f"{n} distinct roots, {cases} native/compiled comparisons passed\n".encode()
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert not report["rejected"] and {r["va"] for r in report["models"]}==fc.ROOTS and len(report["models"])==n
    assert len(report["bodies"])==bodies and len({r["va"] for r in report["bodies"]})==bodies and len(report["cases"])==cases
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in fc.ROOTS for s in range(32)}
    assert all(r["native_cases"]==32 for r in report["models"])
    assert all(not set(c["trace"])&set(report["dead"]) for c in report["cases"])
    if fc is ec:
        assert report["reference_artifact"]==ec.REFERENCE
        assert set(map(int,report["tree_desc"]))==ec.TREES
        assert sum(c["trace"].count(ec.CAS) for c in report["cases"])==48
        assert all(sum(c["trace"].count(v) for c in report["cases"])==96 for v in (ec.STRING,ec.VECTOR,ec.ALLOC,ec.EMPTY))
        for c in report["cases"]:
            if c["va"] in ec.TREES:
                q=report["tree_desc"][str(c["va"])]
                assert all(c["trace"].count(q[k])==1 for k in ("impl","allocator","initialize","begin"))
    else:
        assert sum(c["trace"].count(ip.CAS) for c in report["cases"])==240
        assert sum(sum(c["trace"].count(int(v)+q["store"]) for v,q in report["points"].items()) for c in report["cases"])==416
        assert all(sum(c["trace"].count(v) for c in report["cases"])==160 for v in (ip.STRING,ip.RESULT,ip.ABASE))
        assert len(report["paths"])==2 and all(report["paths"])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188de-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/(name+".py")),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/(name+"_evidence.json")).read_bytes()==evidence
        assert (out/(name+"_fixtures.txt")).read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(name+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/(name+"_fixtures.txt"))])==verdict
    return fc.ROOTS
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs.resolve()
    current,defined,base,ledger,rank=ec.read(i);other=ip.read(i);prior=dict(ledger)
    assert other[1:4]==(defined,base,ledger) and ec.PARENT==ip.PARENT
    data=(i/"libgrowtopia.so").read_bytes();assert ec.rb.digest(data)==ec.mc.lift.SHA
    _,symbols=ec.mc.lift.read_elf(data)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        trees,ids=[f.result() for f in [pool.submit(replay,i,s) for s in SPEC]]
    assert trees==ec.ROOTS and ids==ip.ROOTS and not trees&ids
    roots=trees|ids
    assert len(roots)==21 and roots<=defined-base-set(prior) and not roots&ec.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        if v in ec.TREES:
            model="EmptyTreeCopyModel::Construct";domain=["actual_original_typed_tree_copy","initialized_empty_self_linked_source_header","exact_destination_header_and_padding","no_nonempty_copy_allocation_unwind_concurrency"]
        elif v in ec.VECTORS:
            model="EmptyStringVectorCopyModel::Construct";domain=["actual_original_String_and_vector_member_copy","null_storage_empty_vector","actual_allocate_zero_and_empty_iterator_copy","nullable_positive_String_control","no_nonempty_copy_allocation_unwind_concurrency"]
        else:
            model="IdResultPairCopyModel::Construct";domain=["actual_original_typed_pair_copy","exact_primary_GOT_RTTI_and_zero_offset_base_chain","ordered_vptr_stores","distinct_nullable_positive_typed_controls","no_allocation_unwind_terminal_release_concurrency"]
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==287 and len(union)==30835 and union<=defined and not base&set(ledger) and not ec.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==9184
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==288
    summary=dict(elf_sha256=ec.mc.lift.SHA,parent_catalog_artifact=ec.baseline.CATALOG,parent_inventory_sha256=ec.baseline.INV_SHA,source_delta_artifact=ec.PARENT,source_evidence_artifacts=list(ARTIFACTS),source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30814,new_roots_this_run=len(new),new_native_compiled_cases_this_run=672,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(ec.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=ec.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
