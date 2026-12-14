#!/usr/bin/env python3
"""Independent cumulative incremental185b audit; retain every prior ledger row."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time
import frontier185b as frontier
import avatar_front_arm as arm
import renderer_can_effects as effects
from ordered_tree_single_erase import lift,pinned
PINS=(
 ("avatar_front_arm",1,"bc035e78dba03d614d830670b1c4ae638ce5956f63aec9ce2aeea5aea96f811e","532d01661740e2706defa0f3c72944db16787f1104637985c6d68aae2992447f","17f2df804fa2130b8de5b62f0802d84e83502b65e9a6fe194f5fc82482487c1a"),
 ("renderer_can_effects",3,"474c10460fee129cf2ab1c2d107f917948db14bee92b0a14053842ede5df7887","356cf567d24b6d67a0f262e73bc4aec8314f48b310219e4bff2216e68fb70607","abb4e43fb1e74324952f8ab886e4ee67a97ef8a9a94cbdd3dd90c1c816cd82a1"),
)
FIELDS=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
def canonical(x):return json.loads(json.dumps(x))
def read(inputs):
    return frontier.load(inputs/"catalog",inputs/"rank"/"scale-family-evidence.json",inputs/"delta",inputs/"game"/"game-render-state-inspection.json")
def row(v,model,objects,callbacks):
    return dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))
def worker(job):
    inputs,pin=job;stem,count,eh,fh,vh=pin;start=time.monotonic()
    data=(inputs/"libgrowtopia.so").read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,game=read(inputs)
    p=inputs/stem;report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
    fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==frontier.frontier.CATALOG and report["source_delta_artifact"]==frontier.DELTA
    assert report["coverage_credit"]==0 and not report["rejected"] and not report["structural_rejections"] and report["native_cases"]==32*count
    out={};lines=["gt403-"+stem.replace("_","-")+"-v1"]
    if stem=="avatar_front_arm":
        assert report["inspection_artifact"]==frontier.GAME
        d,rows,raw,literals=arm.derive(data,current,prior,game);v=arm.ROOT
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=arm.fixture(v,d,seed,raw,literals)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        model=dict(va=v,name=rows[v]["name"],size=len(raw[v]),body_sha256=arm.digest(raw[v]),words=arm.words(raw[v]),descriptor=d,model="AvatarFrontArmModel::Calculate",native_cases=32,case_evidence=cases)
        assert canonical([model])==report["models"]
        out[v]=row(v,model["model"],["finite_binary32_geometry","original_adapter_and_rotated_hand_closure","exact_immutable_literals","explicit_initialized_dead_stack_lanes"],["synthetic_host_cosf","synthetic_host_sinf"])
    else:
        assert report["inspection_artifact"]==frontier.frontier.RANK
        ds,raw=effects.derive(data,current,prior,rank,game)
        assert len(ds)==count and canonical([d for _,d in sorted(ds.items())])==report["models"]
        cases=[]
        for v,d in sorted(ds.items()):
            assert v in symbols and frontier.eligible(current,prior,v)
            for seed in range(32):
                e=effects.replay(d,seed,raw);assert e["va"]==v and e["seed"]==seed
                cases.append(e);lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
            out[v]=row(v,"RendererCanEffectsModel::CanRenderEffects",["initialized_finite_signed_search_tree","original_transformed_visibility_lower_bound_and_bed_predicates"],[])
        assert canonical(cases)==report["cases"]
    assert len(out)==count and fixture==("\n".join(lines)+"\n").encode()
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185b-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),str(count)])==verdict
    print(f"{stem}: {count} roots / {count*32} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==60 and not base&prior and prior<=defined
    old_summary=json.loads(pinned(a.inputs/"delta"/"verified-delta-summary.json",frontier.DELTA_SHA))
    assert old_summary["elf_sha256"]==lift.SHA and old_summary["parent_catalog_artifact"]==frontier.frontier.CATALOG and old_summary["delta_sha256"]==frontier.LEDGER_SHA and old_summary["verified_union_count"]==30007 and old_summary["verified_new_roots"]==60
    old_rows=list(csv.DictReader(pinned(a.inputs/"delta"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==60
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={0xe2d0fc,0x1095be8,0x11f54cc,0x11f81c0}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==64 and len(union)==30011 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2048
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=frontier.frontier.CATALOG,parent_inventory_sha256=frontier.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
