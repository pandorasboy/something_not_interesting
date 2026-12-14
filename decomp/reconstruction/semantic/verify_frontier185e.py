#!/usr/bin/env python3
"""Independent cumulative audit of Job pair deque block-copy roots."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185d as frontier
import deque_job_block_copy as dq
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 ("forward","c459a69ca88e55295fd22c28f19d4fbc57b6e8c35f5c30ea219e9798564a841f","0d13b836cdda3954e3c7cc7d37de16c72bf91cf1f433f25cdeb404b20fdfac7a"),
 ("backward","408adfaa7b37cb9306da5b879ac5e80ba2187608e3d4ed85c5562e32482c43ba","0adcd5fd46f3413be8fce1c74bc33d608bcd3baade85ca8556075503b5862159"),
)
VERDICT="061debbc0e33e3763282a6fa46f119872e5e8849ff2c7fa1f7a9ebefd4c15719"
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;lane,eh,fh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane;stem="deque_job_block_copy"
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",VERDICT)
    assert verdict==b"models=2 comparisons=64\n"
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["inspection_artifact"]==16749673188 and report["lane"]==lane and report["assignment_dependency"]==ledger[0x15689b8]
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["structural_rejections"] and not report["rejected"]
    ds,excluded=dq.derive(data,rank,current,prior,lane,ledger[0x15689b8])
    assert not excluded and len(ds)==2 and canonical([d for _,d in sorted(ds.items())])==report["models"]
    lines=["gt403-deque-block-copy-frontier-v1"];cases=[];rows={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        for seed in range(32):
            e=dq.replay(d,seed);assert e["va"]==v and e["seed"]==seed
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
        objects=["original_deque_block_copy_and_iterator_closure","initialized_permuted_blocks_direction_valid_copy","synthetic_typed_element_assignment_snapshot"]
        callbacks=["synthetic_assignment:0x15689b8"]
        rows[v]=dict(elf_va=f"{v:08x}",model="DequeBlockCopyFrontierModel::Copy",native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))
    assert canonical(cases)==report["cases"] and fixture==("\n".join(lines)+"\n").encode() and len(cases)==64
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185e-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_block_copy_frontier_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),"2"])==verdict
    print(f"{lane}: 2 roots / 64 comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==91 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"next-prior"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==91
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={0x15bf188,0x16109d0,0x15bf25c,0x1610adc}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==95 and len(union)==30042 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==3136
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
