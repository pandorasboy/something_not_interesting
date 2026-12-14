#!/usr/bin/env python3
"""Independent cumulative audit of 15 Vulkan handle destruction wrappers."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185j as frontier
import vulkan_destroy_handles as vk
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(("vulkan-handles","752fab34af701e4c412456e9927bb3573021e83f81e3c26c05f8799b615de534","750b4438822fac5b96c05ab2ba1b44faf7f2573b9d43944395d2e52b2de726c0"),)
VERDICT="f1672cee63f299c262d1be5305e8c9eb16a9004d2b44c7213354c58229fd2cbc"
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",latest=i/"latest",newest=i/"newest",assignment=i/"assignment",baseline=i/"baseline",notification=i/"notification",deque=i/"deque",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;lane,eh,fh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane;stem="vulkan_destroy_handles"
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",VERDICT)
    assert verdict==b"models=15 comparisons=480\n"
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==vk.DELTA==16775353970
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit_pending_compiled_comparison"] is True
    assert not report["structural_rejections"] and not report["rejected"]
    ds,raws,excluded=vk.derive(data,current,rank,prior)
    assert len(ds)==15 and not excluded
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==15 and set(models)==set(ds)
    lines=["gt403-vulkan-destroy-handles-v1"];rows={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=vk.fixture(v,d,seed,raws[v])
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        assert canonical(dict(va=v,descriptor=d,native_cases=32,case_evidence=cases))==models[v]
        objects=["exact_direct_writable_bss_context_pointer_slot","exact_defined_driver_function_pointer_GOT_relocation","synthetic_initialized_device_and_allocator_context_fields","null_or_nonnull_64bit_handle_and_exact_clear"]
        callbacks=["synthetic_void_driver_callback:"+d["dispatch"]["symbol"]["name"]]
        rows[v]=dict(elf_va=f"{v:08x}",model="VulkanDestroyHandlesModel::Destroy",native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(callbacks,separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(rows)==15
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185k-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),"15"])==verdict
    print(f"{lane}: 15 roots / 480 comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==134 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"deque"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==134
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)==set(range(0x16e9984,0x16e9ccc+1,60))
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==149 and len(union)==30096 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==4864
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.old.old.old.old.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=480,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
