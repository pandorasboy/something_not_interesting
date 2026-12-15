#!/usr/bin/env python3
"""Independent catalog187b HTTP deque destructor replay and cumulative ledger audit."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_http_destroy as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,0x1518818,16856290032,"616f1c7e1b4f9bedfdc8c1d5de0ed1394c0a36db2ec9f7d11c0cb358a6f4e125","57072131efedf1f9ef3c12cd711f79907b665ea98e0295451d874b813d1765bf"),
 (1,0x1545270,16856165773,"f2f784148a690bf70913133607be6bd2bd3ac31f8c4eb574540b182130529b6d","ed94a1b7e11dbf7754948bc7f2ffb4cf94c51fd3b41df27be93f204a611065e0"),
)
VERDICT="3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"
def worker(job):
    i,pin=job;lane,root,artifact,eh,fh=pin
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_http_destroy_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"deque_http_destroy_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",VERDICT)
    assert verdict==b"1 distinct roots, 32 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert report["models"]==[root] and not report["rejected"]
    assert report["descriptor"]["roots"]=={str(root):2}
    assert len(report["cases"])==32 and {(c["va"],c["seed"]) for c in report["cases"]}=={(root,s) for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187b-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_http_destroy_evidence.json").read_bytes()==evidence
        assert (out/"deque_http_destroy_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_http_destroy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_http_destroy_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {root:08x}, 32 comparisons",flush=True)
    objects=["initialized_valid_three_node_deque_and_map","exact_16_byte_element_stride_and_original_trivial_typed_destroy","original_begin_end_range_and_base_destruction","normal_return_no_real_free_unwind_or_concurrency"]
    callbacks=["synthetic_typed_node_and_map_deallocate"]
    return root,dict(elf_va=f"{root:08x}",model="DequeHttpDestroyModel::Destroy",native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=2
    current,base,ledger,rank,old=rm.read(i)
    current2,defined,base2,rank2=rm.baseline.read(i)
    assert current==current2 and base==base2 and rank==rank2
    prior=dict(ledger);new={}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for v,row in pool.map(worker,[(i,p) for p in PINS]):
            assert v in symbols and v in defined and v not in base and v not in ledger and v not in new and v not in rm.jd.EXCLUDED
            new[v]=row
    assert set(new)=={0x1518818,0x1545270}
    assert all(v in {m["va"] for g in rank["groups"] if g["skeleton_sha256"]==rm.GROUPS[2] for m in g["members"]} for v in new)
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==56 and len(union)==30604 and union<=defined and not base&set(ledger) and not rm.jd.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==1792
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==57
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30602,new_roots_this_run=len(new),new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.jd.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
