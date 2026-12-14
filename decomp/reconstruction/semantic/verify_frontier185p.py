#!/usr/bin/env python3
"""Independent cumulative audit of concrete renderer owned-member layouts."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185o as frontier
import renderer_owned_layouts as rm
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 (0,"nondeleting","716c87bc86318de3837207aedd7aa50ec2c4d19bfd249b5b868cdd1c11ed3881","511b07c3ffb097754360c0f69eb040f2161ef7fdf575591d6f28cff731e43da3"),
 (1,"deleting","83c874eba628ae24b5e863d96d0d956f1ae15cccbfd5435ce9d3879b441f13fd","719b282c7f8d2fdf777605e9337e43b57863f1eaa5b44ae575762c8e6649271f"),
)
VERDICT="4d54e035d6bda0f2db20c9264e3054c8cc09b21f8f615ba0768c1e5c5d6513ba"
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",latest=i/"latest",newest=i/"newest",assignment=i/"assignment",baseline=i/"baseline",notification=i/"notification",deque=i/"deque",vulkan=i/"vulkan",two_string=i/"two-string",two_deque=i/"two-deque",custom=i/"custom",final_deque=i/"final-deque",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;kind,lane,eh,fh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane;stem="renderer_owned_layouts"
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",VERDICT)
    assert verdict==b"models=26 comparisons=832\n"
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["inspection_artifact"]==16749673188 and report["kind"]==kind and report["coverage_credit"]==0 and report["native_cases"]==832
    assert not report["structural_rejections"] and not report["rejected"]
    old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",rm.av.INSPECT_SHA))
    image,ds,raws,rows,common,extra,excluded=rm.derive(data,current,rank,prior,old,kind)
    assert not excluded and len(ds)==26 and canonical(common)==report["common"] and canonical(extra)==report["extra"]
    models={m["va"]:m for m in report["models"]};assert len(models)==len(report["models"])==26 and set(models)==set(ds)
    lines=["gt403-renderer-owned-layouts-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=rm.fixture(image,v,raws[v],d,seed,raws,common,extra)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,name=rows[v]["name"],body_sha256=rm.digest(raws[v]),descriptor=d,model="RendererOwnedLayoutsModel::Destroy",native_cases=32,case_evidence=cases)
        assert canonical(m)==models[v]
        objects=["concrete_primary_rtti_and_slot","original_generic_avatar_base_and_tree_closure","initialized_disjoint_owned_pointers:"+",".join(hex(f) for f in d["fields"]),"ordered_synthetic_free_no_lifetime","deleting_D0" if kind else "nondeleting_D1_D2"]
        out[v]=dict(elf_va=f"{v:08x}",model=m["model"],native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(["synthetic_free"],separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==26
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185p-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),"26"])==verdict
    print(f"{lane}: 26 roots / 832 comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==178 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"final-deque"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==178
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={0xfebe54,0x1006680,0x10067dc,0x1006f74,0x1036e68,0x103d4cc,0x1048c48,0x104b1c4,0x1060184,0x10f9df4,0x10fa7d0,0x10fc01c,0x10fcd54,0x110397c,0x1108ba8,0x110e848,0x110f2e4,0x1112454,0x1146130,0x114cdc0,0x116a98c,0x1192f1c,0x11bd1f8,0x11d6d38,0x11e82b4,0x11f628c,0xfebe9c,0x10066c8,0x1006824,0x1006fbc,0x1036eb0,0x103d514,0x1048c84,0x104b20c,0x10601c0,0x10f9e3c,0x10fa818,0x10fc064,0x10fcd9c,0x11039c4,0x1108bf0,0x110e890,0x110f32c,0x1112490,0x114616c,0x114cdfc,0x116a9d4,0x1192f58,0x11bd234,0x11d6d74,0x11e82f0,0x11f62d4}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==230 and len(union)==30177 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==7456
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.old.old.old.old.old.old.old.old.old.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=1664,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
