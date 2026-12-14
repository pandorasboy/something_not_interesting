#!/usr/bin/env python3
"""Independent cumulative audit of sitting customization and Job pair assignment."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185c as frontier
import avatar_sitting_custom as sit
import job_pair_assignment as pair
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 ("avatar_sitting_custom",128,"e2a1fdd113f382d8dec00c399b3c87410c2f8f55bc1ca2d25d52241d79c3f3ed","5408d191fe6f8daae9c9cebb6de0e8c896e6feec16396428d0cf5c4db0258e7a","fa88dd50526b3e32bed772f3ca5c7f7be01816c48486994d07fca24a6e2b4bdf"),
 ("job_pair_assignment",32,"2f0aba2b94d5217c1b13ecf372d4da7e7dbea459e9f6d521143c4f4428718fcd","2ae63a8b4d59f302916dd7408f57181439824bdab55e68454b837d9fc6ee619e","17f2df804fa2130b8de5b62f0802d84e83502b65e9a6fe194f5fc82482487c1a"),
)
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;stem,count,eh,fh,vh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,game=read(i)
    p=i/stem;report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models=1 comparisons={count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["structural_rejections"] and not report["rejected"]
    lines=["gt403-"+stem.replace("_","-")+"-v1"];cases=[]
    if stem=="avatar_sitting_custom":
        assert report["inspection_artifact"]==16660023881
        v=sit.SIT;shared=sit.derive(data,game,current,prior)
        m=dict(shared[0][v],root=v,model="AvatarSittingCustomModel::Calculate")
        assert canonical([m])==report["models"]
        assert canonical(list(shared[0].values()))==report["bodies"] and canonical(list(shared[1].values()))==report["bindings"]
        assert canonical(shared[2])==report["calls"] and canonical({k:list(b) for k,b in shared[3].items()})==report["literals"]
        for seed in range(count):
            e=sit.fixture(v,seed,shared);assert e["va"]==v and e["seed"]==seed
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
        model=m["model"];objects=["finite_binary32_initialized_rect_scale_base_and_facing","original_sitting_custom_and_chair_shift_closure","exact_immutable_grid_literals","custom_enabled_tile_present_and_fallback_paths"];callbacks=["synthetic_typed_NetAvatar_GetTileWeAreOver","synthetic_typed_Tile_GetItemID"]
    else:
        assert report["inspection_artifact"]==16749673188
        v=pair.ROOT;old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",pair.sa.INSPECT_SHA))
        image,d,raws=pair.derive(data,current,rank,prior,old)
        assert canonical([d])==report["models"]
        for seed in range(count):
            vals,e=pair.fixture(image,v,raws[v],d,seed,raws);assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        model="JobPairAssignmentModel::AssignPair";objects=["original_scalar_pair_member_assignment","original_smartptr_copy_atomic_exchange_and_nonterminal_decrement","initialized_disjoint_handles_and_positive_surviving_reference_counts"];callbacks=[]
    assert v in symbols and frontier.eligible(current,prior,v)
    assert canonical(cases)==report["cases"] and fixture==("\n".join(lines)+"\n").encode() and len(cases)==count
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185d-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),"1"])==verdict
    print(f"{stem}: 1 root / {count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return {v:dict(elf_va=f"{v:08x}",model=model,native_compiled_cases=str(count),conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==89 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"prior"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==89
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={sit.SIT,pair.ROOT}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==91 and len(union)==30038 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==3008
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=160,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
