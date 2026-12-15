#!/usr/bin/env python3
"""Independent incremental audit of error-handler and empty-range copy roots."""
import argparse,json,os,pathlib,subprocess,tempfile,time
import error_handler_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16869899408
EXPECTED={0x14633ac,0x146333c,0x1571220,0x1591720}
def replay(i):
    path=i/"error_handler_copy"
    evidence=pinned(path/"error_handler_copy_evidence.json","a96987908827d42fa3075465f8fc9c2cdbdf12cc3453bd2e5a76329ae225a76d")
    fixtures=pinned(path/"error_handler_copy_fixtures.txt","2dfef54d67e3f1c0262f3cf6ed1416ce0281bf02f9198f41f1328262fe96d218")
    verdict=pinned(path/"compiled-native-result.txt","fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe")
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert not report["rejected"] and {r["va"] for r in report["models"]}==EXPECTED==set(fc.ROOTS) and len(report["models"])==4 and all(r["native_cases"]==32 for r in report["models"])
    assert len(report["bodies"])==15 and len({b["va"] for b in report["bodies"]})==15
    cases=report["cases"];assert len(cases)==128 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    points={int(v):p for v,p in report["points"].items()}
    assert points[fc.SESSION]["point"]==31101688 and points[fc.IDENTITY]["point"]==31102080 and points[fc.REST]["point"]==31111368
    assert report["paths"]==[["_ZTIN11ubiservices19SessionErrorHandlerE","_ZTIN11ubiservices20IdentityErrorHandlerE"],["_ZTIN11ubiservices20IdentityErrorHandlerE","_ZTIN11ubiservices16RestErrorHandlerE"]]
    assert sum(len(c["stores"]) for c in cases)==160
    assert sum(c["trace"].count(fc.TREE) for c in cases)==96
    assert sum(c["trace"].count(fc.EMPTY) for c in cases)==32
    for c in cases:
        v,s=c["va"],c["seed"]
        chain=[] if v in (fc.TREE,fc.EMPTY) else [fc.REST,fc.IDENTITY]+([fc.SESSION] if v==fc.SESSION else [])
        assert c["stores"]==[a+points[a]["store"] for a in chain]
        assert not set(c["trace"])&set(report["dead"])
        assert c["trace"].count(fc.TREE)==c["trace"].count(0x1614600)==(0 if v==fc.EMPTY else 1)
        if v==fc.EMPTY:
            assert c["args"][0]==c["args"][1] and c["result"][0]==c["args"][2]
            assert not c["reads"] and not c["writes"] and c["trace"].count(0x15937f0)==2
        else:
            assert c["result"][0]==0
            base,source=c["inputs"][2:4];off=0 if v==fc.TREE else 24
            assert set(c["reads"])==set(range(source+off+16,source+off+24))|(set(range(source+8,source+21)) if chain else set())
            assert set(c["writes"])==set(range(base+off+8,base+off+12))|set(range(base+off+16,base+off+48))|(set(range(base,base+21)) if chain else set())
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187z-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        fc.generate(i,out)
        assert (out/"error_handler_copy_evidence.json").read_bytes()==evidence
        assert (out/"error_handler_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"error_handler_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"error_handler_copy_fixtures.txt")])==verdict
    return EXPECTED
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
        domain=["actual_original_copy_path","distinct_source_destination","no_heap_unwind_concurrency"]
        if v==fc.EMPTY:
            model="ErrorHandlerCopyModel::CopyEmptyRange";domain+=["equal_iterators","returns_unchanged_destination_pointer","no_object_memory_access"]
        else:
            domain+=["initialized_empty_tree_header","destination_self_referential_header","actual_allocator_and_tree_impl_initialization","nonempty_tree_excluded"]
            if v==fc.TREE:model="ErrorHandlerCopyModel::CopyEmptyTree"
            else:
                model="ErrorHandlerCopyModel::CopySession" if v==fc.SESSION else "ErrorHandlerCopyModel::CopyIdentity"
                domain+=["actual_RestErrorHandler_scalar_copy","exact_primary_vptr_GOT_RTTI","map_at_offset_24"]
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==225 and len(union)==30773 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==7200
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==226
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30769,new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
