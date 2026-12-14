#!/usr/bin/env python3
"""Independent incremental audit on full catalog185: exact 60-root union.
Replay all new original bodies and compile their independent C++ models.
"""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time
import frontier185 as frontier
import jump_frame_vectors as frames
import pointer_range_destroy as destroy
import vector_erase_frontier as vector
from ordered_tree_single_erase import lift,pinned
BASE=0x100000
PINS=(
 ("frames","jump_frame_vectors",25,"58a829a18e8a6c1f79eb0ae6c2af8ab064926657670d6bfc0a48dd7c71e2f6f5","6205e442e041f0d2c5fddb3230403f255eba5c6773fdf788c62e91777ba83a7f","fe18041e3fe7deaa01c6c8ef96233a10d191de6a9c91577f4c9a96aafc87634f"),
 ("destroy","pointer_range_destroy",13,"2071cdaecabecd31e8cc8fc660f5f6c54ff3aae4ef921e69d627736be31c0275","83ca59f5796b38059ce7f2318d13ef3f5ff930fe5387819d29cf230253a0d321","843c6782e843f41f9781d2a89da2952a90fa4676e08c2fd4ce9b669d858097cf"),
 ("vector-erase","vector_erase_frontier",22,"3228d5b97d8b83b6cb1bff0c942d9c4fc167dea0aaefd466b6839aabcb83c68b","70157fbe31466eec71bec81490015de3c85541d2945b248055e07345a99b32ac","de1d0890a684ee5ebfc2b52fb5a6669fd421ab5692e35b33db14ce1fa3eccf46"),
)
EXCLUDED={0x1563644,0x15d19ac,0x15d1bb0,0x15d1db4,0x15dbe7c,0x15dbf24,0x15dbfcc,0x15e5564,0x15f557c,0x15f5788}
def canonical(x):return json.loads(json.dumps(x))
def read_frontier(inputs):return frontier.load(inputs/"catalog",inputs/"rank"/"scale-family-evidence.json")
def metadata(lane,d):
    specs={
      "frames":("JumpFrameVectorModel::Build",["eight_byte_immutable_original_frame_data","original_successful_operator_new_and_three_pointer_vector_return","synthetic_malloc_no_lifetime"]),
      "destroy":("PointerRangeDestroyModel::Destroy",["initialized_finite_contiguous_range","original_addressof_and_allocator_traits_destroy_loop","synthetic_typed_element_destroy_no_lifetime"]),
      "vector-erase":("VectorEraseFrontierModel::Erase",["initialized_valid_contiguous_vector_range","original_iterator_and_copy_loop_and_tail_destruction","synthetic_typed_assignment_snapshots_and_element_destroy_no_lifetime"]),
    }
    model,objects=specs[lane]
    callbacks=["synthetic_typed_boundary:"+str(e["kind"])+":"+hex(e["body"]["va"]) for _,e in d.get("boundaries",[])]
    if lane=="frames":callbacks=["synthetic_malloc:8_bytes"]
    return dict(model=model,native_cases=32,conditional_global=False,conditional_objects=sorted(objects),callbacks=sorted(set(callbacks)),
                game_state_immutable=lane=="frames",guarded_fp_semantic=False,fp_domain="",
                game_state_local_closure=True,conditional_frontier185=True,**{"conditional_"+lane.replace("-","_"):True})
def worker(job):
    inputs,pin=job;lane,stem,count,eh,fh,vh=pin;start=time.monotonic()
    data=(inputs/"libgrowtopia.so").read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data)
    current,rank=read_frontier(inputs);p=inputs/lane
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
    fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==frontier.CATALOG and report["inspection_artifact"]==frontier.RANK
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"]
    if lane=="frames":
        image,ds,raw=frames.derive(data,rank,current)
        replay=lambda d,seed:frames.replay(image,d,seed,raw)
        assert not report["structural_rejections"]
    elif lane=="destroy":
        ds=destroy.derive(data,rank,current);replay=destroy.replay
        assert not report["structural_rejections"]
    else:
        ds,excluded=vector.derive(data,rank,current);replay=vector.replay
        assert canonical(excluded)==report["structural_rejections"] and {e["va"] for e in excluded}==EXCLUDED and len(excluded)==10
        assert sum(d["single"] for d in ds.values())==11
    models={m["root"]:m for m in report["models"]}
    assert len(ds)==len(models)==len(report["models"])==count and set(ds)==set(models)
    assert len(report["cases"])==count*32
    lines=["gt403-"+stem.replace("_","-")+"-v1"];k=0;out={}
    for v,d in sorted(ds.items()):
        r=current[v];assert v in symbols and r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
        assert canonical(d)==models[v],(lane,hex(v),"descriptor")
        for seed in range(32):
            e=replay(d,seed)
            assert e["va"]==v and e["seed"]==seed
            assert canonical(e)==report["cases"][k],(lane,hex(v),seed,"native case")
            k+=1
            lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
        out[v]=metadata(lane,d)
    assert fixture==("\n".join(lines)+"\n").encode()
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror",
                        "-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),str(count)])==verdict
    print(f"{lane}: {count} roots / {count*32} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def verify(data,text,symbols,inputs,names,base,machine_rows,existing,workers=3):
    assert hashlib.sha256(data).hexdigest()==lift.SHA and data==(inputs/"libgrowtopia.so").read_bytes()
    assert lift.read_elf(data)==(text,symbols)
    current,rank=read_frontier(inputs);assert base==BASE and 1<=workers<=4
    out={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        for lane in pool.map(worker,[(inputs,p) for p in PINS]):
            for v,d in lane.items():
                a=v+base
                assert v in symbols and names[a]==current[v]["name"]
                assert a not in machine_rows and a not in existing and a not in out
                out[a]=d
    assert len(out)==60 and sum(d["native_cases"] for d in out.values())==1920
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=3)
    a=p.parse_args();start=time.monotonic();current,_=read_frontier(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();text,symbols=lift.read_elf(data)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    prior={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(prior)==29947
    names={v+BASE:r["name"] for v,r in current.items()};machine={v+BASE for v,r in current.items() if r["machine_lift"]};existing={v+BASE for v,r in current.items() if r["semantic_model"]}
    delta=verify(data,text,symbols,a.inputs,names,BASE,machine,existing,a.workers)
    new={v-BASE for v in delta};union=prior|new
    assert new<=defined and not new&prior and len(union)==30007
    ledger={}
    for va,d in delta.items():
        v=va-BASE;ledger[v]=dict(elf_va=f"{v:08x}",model=d["model"],native_compiled_cases=str(d["native_cases"]),conditional_objects=json.dumps(d["conditional_objects"],separators=(",",":")),callbacks=json.dumps(d["callbacks"],separators=(",",":")))
    assert len(ledger)==60 and sum(int(r["native_compiled_cases"]) for r in ledger.values())==1920
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        fields=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
        print("\t".join(fields),file=f)
        for v in sorted(ledger):
            values=[ledger[v][k] for k in fields];assert all("\t" not in x and "\n" not in x for x in values)
            print("\t".join(values),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=frontier.CATALOG,parent_inventory_sha256=frontier.INVENTORY_SHA,
                 source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,
                 defined_dynamic_starts=len(defined),parent_modeled=29947,prior_verified_union_count=len(prior),
                 new_roots_this_run=len(new),new_native_compiled_cases_this_run=1920,verified_new_roots=len(ledger),verified_new_native_compiled_cases=1920,
                 lost_prior_roots=len(prior-union),duplicate_roots=len(prior&new),verified_union_count=len(union),
                 remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
