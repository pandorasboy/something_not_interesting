#!/usr/bin/env python3
"""Independent catalog186f audit. Re-execute both exact original closures
and independently compile C++; match all evidence and historical rows."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_websocket_destroy as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,2,16845293512,"52e7e899f4845069ba7a6898cfd03de1a84c6cd28777d8c118e76f1f517ed681","67b6c2850bfaeaeb10815de2db565d20a5ebc88e0d18c6659f34b8d7d222a0ce","72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"),
)
PARENT=16845473673
PARENT_SHA="489253086d7f08cf9220f23a191c1dca839896e35cff155feb6ffd417b7fb9e0"
PARENT_SUMMARY_SHA="c8b1d665916d5c17ae3824e38a2335bb2d760cc0c5f93152caa5dc54c9b1370c"
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_websocket_destroy_evidence.json",eh)
    report=json.loads(evidence)
    fixture=pinned(p/"deque_websocket_destroy_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} distinct roots, {32*count} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["source_delta_artifact"]==rm.DELTA
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==count and set(models)==set(rm.ROOTS[lane])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186f-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        # Generate does not consume any source lane report or fixture.
        # It re-derives exact ELF bodies and executes every original fixture.
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_websocket_destroy_evidence.json").read_bytes()==evidence
        assert (out/"deque_websocket_destroy_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_websocket_destroy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_websocket_destroy_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return {v:dict(elf_va=f"{v:08x}",model="JobDequeDestroyModel::Destroy",native_compiled_cases="32",conditional_objects="[]",callbacks="[]") for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=2
    current,base,source_ledger,rank,old=rm.read(i)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    parent=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY_SHA))
    assert parent["elf_sha256"]==rm.mc.lift.SHA and parent["parent_catalog_artifact"]==rm.CATALOG and parent["parent_inventory_sha256"]==rm.INV_SHA and parent["prior_delta_artifact"]==rm.DELTA and parent["prior_delta_sha256"]==rm.LEDGER_SHA and parent["delta_sha256"]==PARENT_SHA and parent["verified_union_count"]==30313
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};prior=set(ledger)
    assert len(old_rows)==len(ledger)==66 and all(ledger[k]==v for k,v in source_ledger.items()) and prior-set(source_ledger)=={0x1568258,0x15be934,0x156830c,0x15beae4}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.EXCLUDED
                new[v]=row
    assert set(new)==set(sum(rm.ROOTS,())) and len(new)==2
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==66 and len(ledger)==68 and len(union)==30315 and union<=defined and not base&set(ledger) and not rm.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==2176 and sum(int(r["native_compiled_cases"]) for r in new.values())==64
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==69
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INV_SHA,prior_delta_artifact=PARENT,prior_delta_sha256=PARENT_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),native_source_delta_artifact=rm.DELTA,full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
