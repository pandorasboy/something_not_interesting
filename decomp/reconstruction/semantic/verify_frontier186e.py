#!/usr/bin/env python3
"""Independent catalog186e audit. Re-execute both exact original closures
and independently compile C++; match all evidence and historical rows."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_job_destroy as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,2,16846131293,"eeb662a01c1fef710f764a58c3ed8dcfd5cd98ac253b8dec56d4ecef4372ba20","9dd90df337fc598196fb91a0283f7799ff4617601a94d5b8dce316bfeb35cee6","72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"),
 (1,2,16846525118,"e0e2d72b1ea81956d1a9dc097963d9ad635576a6aaeddedbf1eea8caa2bc64bf","05cf3d2753681734f664bc844ec9bf81477a7949456daeeda2bd5e2a68560dfe","72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_job_destroy_evidence.json",eh)
    report=json.loads(evidence)
    fixture=pinned(p/"deque_job_destroy_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} distinct roots, {32*count} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["source_delta_artifact"]==rm.DELTA
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==count and set(models)==set(rm.ROOTS[lane])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186e-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        # Generate does not consume any source lane report or fixture.
        # It re-derives exact ELF bodies and executes every original fixture.
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_job_destroy_evidence.json").read_bytes()==evidence
        assert (out/"deque_job_destroy_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_job_destroy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_job_destroy_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return {v:dict(elf_va=f"{v:08x}",model="JobDequeDestroyModel::Destroy",native_compiled_cases="32",conditional_objects="[]",callbacks="[]") for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=2
    current,base,ledger,rank,old=rm.read(i);prior=set(ledger)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"delta"/"verified-delta.tsv",rm.LEDGER_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.EXCLUDED
                new[v]=row
    assert set(new)==set(sum(rm.ROOTS,())) and len(new)==4
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==62 and len(ledger)==66 and len(union)==30313 and union<=defined and not base&set(ledger) and not rm.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==2112 and sum(int(r["native_compiled_cases"]) for r in new.values())==128
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==67
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INV_SHA,prior_delta_artifact=rm.DELTA,prior_delta_sha256=rm.LEDGER_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
