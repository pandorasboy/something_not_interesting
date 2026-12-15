#!/usr/bin/env python3
"""Independent first catalog187 frontier: fresh original dispatch replay and
C++ compilation, exact evidence, and disjointness from the integrated catalog."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import auto_ptr_frontier_families as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,19,16853693451,"94f030f92f06c4452fe6252e2439e0b611c8de0416b47e5acad44a8be4aa736f","45802ce961e90119f6ee7e88983a92160e16638866818e93114872e602959514","0ec7028aad3ba6f6a1fb4836c648f71dbbf393bb69c3b0a8b57a10bd7ff44622"),
 (1,18,16853603762,"80f74a167012c60de16d9df79fec095004c4ca2727c2acd52b07bc6f0f3eebe5","47be354ea35b0274db6bd18530a33c2ba196dfca18ef12cea5d53bfd944c2165","fd00d6d8ecca8c03eecd01951f9053d411fccd7ab0055efecd4a684dea115c42"),
 (2,17,16854955196,"7c7cf7f6149ec85cae9f181f09a1616fcf015a5b1315b488c4a69542fe957eda","02beb4391a36f2cb9a4a91468b32f96f0b26729a1666938a64e58ec58ec9e5ce","f2060b52d69a9e7034b7f552d913d50340303fd6f8aca7106bbc212db7bd33c2"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"auto_ptr_frontier_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"auto_ptr_frontier_fixtures.txt",fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} roots, {32*count} native/C++ comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["inspection_artifact"]==rm.RANK
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models=set(report["models"])
    assert len(models)==len(report["models"])==count and models=={int(v) for v in report["descriptors"]}
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in models for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"auto_ptr_frontier_evidence.json").read_bytes()==evidence
        assert (out/"auto_ptr_frontier_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"auto_ptr_frontier_families_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"auto_ptr_frontier_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    names=("ResetDirect","ResetVirtual","DestroyVirtual")
    out={}
    for v in sorted(models):
        d=report["descriptors"][str(v)]
        assert d["kind"]==lane
        objects=["initialized_distinct_handle_and_pointee_regions","null_or_exact_concrete_typed_pointee","normal_return_no_real_teardown_or_unwind"]
        if lane==0:
            callbacks=["synthetic_defined_destructor:"+d["dtor"]["symbol"],"synthetic_defined_reference_clear:"+d["free_binding"]["symbol"]]
            objects+=["original_RootObject_delete_wrapper_with_exact_freeMemory_arguments"]
        else:
            assert d["virtual"]["static_owner"]==d["owner"] and d["virtual"]["rtti_path"]
            callbacks=["synthetic_primary_D0:"+next(a for a in d["virtual"]["target"]["aliases"] if a.endswith("D0Ev"))]
            objects+=["exact_primary_vtable_D0_slot_and_unique_zero_offset_RTTI_path"]
        out[v]=dict(elf_va=f"{v:08x}",model="AutoPtrFrontierModel::"+names[lane],native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=3)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=3
    current,defined,base,rank=rm.read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.lift.SHA
    _,symbols=rm.lift.read_elf(data)
    expected={m["va"] for g in rank["groups"] if g["skeleton_sha256"] in rm.GROUPS for m in g["members"]}-base
    assert len(expected)==54
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in new and v not in rm.EXCLUDED
                new[v]=row
    assert set(new)==expected and len(new)==54
    union=base|set(new)
    assert len(base)==30548 and len(defined)==48120 and len(union)==30602 and union<=defined and not base&set(new) and not rm.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in new.values());assert comparisons==1728
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(new):
            vals=[new[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==55
    summary=dict(elf_sha256=rm.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INV_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base),new_roots_this_run=len(new),new_native_compiled_cases_this_run=comparisons,verified_new_roots=len(new),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len(base-union),duplicate_roots=len(base&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
