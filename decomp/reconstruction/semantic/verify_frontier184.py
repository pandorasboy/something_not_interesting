#!/usr/bin/env python3
"""Second independent incremental audit on full catalog184. Replay only the
56 new roots, recompile every independent C++ model, and prove the exact
disjoint union with the prior pinned 169-root verified delta.
"""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,subprocess,tempfile,time
import frontier184 as frontier
import deque_front_capacity as front
import deque_pop_front as pop
import render_timing as render
import tree_assign as tree
from ordered_tree_single_erase import lift,pinned
BASE=0x100000
PINS=(
 ("front","deque_front_capacity",10,"ae026f490943abb1ac2066ade9916e0fc8ac1ca3526cbb8fc38468f22336ea18","8e5a88c63dbe9668e3da8d48eb18d8caa7296da13b77b578a90b11109f205c70","1d47a55b29a6fd003368d7ac046dc212b6bb6cce56f9d3404bbae06e06a66a32"),
 ("pop","deque_pop_front",16,"1bc0f17adddb28d3e9a257f7ae093fc7b77744fcfc97f51b4d5ee6e4d7716e50","f54af938f9037acd9647185203ee4d57f8957d3875a8bc88cdb3d0440144365d","f2572e457c35efcebc68ecce46d72fc0b03d9774635f54d925b831469163ee74"),
 ("scale","render_timing",5,"5ed01d790f92511a5fb780802a9f1e3a79b87ba1b0bf5f344b23f9dfeceb8454","e31e5ab9eaf63c9fcb8dd30278a6646703d54153e14510d26040aac665454a86","88decc0322577ab6e3916933459d486737e45d7be94a3058f4c12078db11a7ce"),
 ("glow","render_timing",6,"956fd4a9d1a45bd661a414483b380c04c23e2d7ed8dbd36cc044e09a7fefe2c3","8fcc180fb7e0119b3467b6ed1eee366fbea29f6783202d1dbeec4c94e76098b6","ebff1bc3588e08b77d7bc0a28c2c4b909bf8848ca8fa3f2e0e362cc506d8e4a2"),
 ("tree-assign","tree_assign",19,"799e10e6c0893d7fe85fce17da4b645145f264d69a7ca3c66a58bd7a34cdc01d","627ae11549f2f4866df3e85141b09948f6b609d8420d5454f1890ec58726746a","15df02e8e49c145954d83c6fa38d15dd6cac12f60fdf8fba2baa4157fe6e76ac"),
)
def canonical(x):return json.loads(json.dumps(x))
def read_frontier(inputs):
    return frontier.load(inputs/"catalog",inputs/"delta",inputs/"rank"/"scale-family-evidence.json")
def metadata(lane,d):
    fp=lane in ("scale","glow")
    if lane=="front":
        model="DequeMapCapacity::Recenter"
        objects=["bounded_initialized_deque","front_reservation_guard_and_original_recenter_and_set_node_closure","synthetic_map_copy_allocate_deallocate_boundaries"]
    elif lane=="pop":
        model="DequePopFront::Pop"
        objects=["initialized_nonempty_deque_at_block_boundary","original_buffer_size_arithmetic_and_iterator_mutation","synthetic_destroy_and_deallocate_no_lifetime"]
    elif lane=="tree-assign":
        model="TreeAssignModel::Assign"
        objects=["valid_finite_tree_header_and_link_snapshots","original_clear_recursive_erase_recursive_copy_extrema_and_assignment","synthetic_per_node_destroy_clone_no_payload_or_lifetime"]
    else:
        model="RenderTimingModel::"+("Scale" if lane=="scale" else "Glow")
        objects=["initialized_singleton_and_finite_renderer_state","original_timing_helpers_and_immutable_1000_float","no_live_clock_or_renderer_initialization"]
    callbacks=["synthetic_typed_boundary:"+str(e["kind"])+":"+hex(e["body"]["va"]) for _,e in d.get("boundaries",[])]
    return dict(model=model,native_cases=32,conditional_global=fp,conditional_objects=sorted(objects),callbacks=sorted(set(callbacks)),
                game_state_immutable=fp,guarded_fp_semantic=fp,fp_domain="finite_initialized_state_round_to_nearest" if fp else "",
                game_state_local_closure=True,**{"conditional_"+lane.replace("-","_"):True})
def worker(job):
    inputs,pin=job;lane,stem,count,eh,fh,vh=pin;start=time.monotonic()
    data=(inputs/"libgrowtopia.so").read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data)
    current,rank=read_frontier(inputs)
    p=inputs/lane
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
    fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==frontier.CATALOG and report["source_delta_artifact"]==frontier.DELTA and report["inspection_artifact"]==frontier.RANK
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["structural_rejections"] and not report["rejected"]
    if lane=="front":
        ds,excluded=front.derive(data,rank,current);assert not excluded
        replay=front.replay
    elif lane=="pop":
        ds,excluded=pop.derive(data,rank,current);assert not excluded
        replay=pop.replay
    elif lane=="tree-assign":
        ds,excluded,deferred=tree.derive(data,rank,current)
        assert not excluded and canonical(deferred)==report["deferred"] and {e["va"] for e in deferred}=={0x1564004}
        replay=tree.replay
    else:
        assert report["group"]==lane
        image,ds=render.derive(data,rank,current,lane)
        replay=lambda d,seed:render.fixture(image,d,seed)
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
        args=[str(exe),str(p/(stem+"_fixtures.txt")),str(count)]
        if lane in ("scale","glow"):args.append("0" if lane=="scale" else "1")
        assert subprocess.check_output(args)==verdict
    print(f"{lane}: {count} roots / {count*32} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def verify(data,text,symbols,inputs,names,base,machine_rows,existing,workers=4):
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
    assert len(out)==56 and sum(d["native_cases"] for d in out.values())==1792
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();current,_=read_frontier(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();text,symbols=lift.read_elf(data)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    prior={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(prior)==29813
    names={v+BASE:r["name"] for v,r in current.items()};machine={v+BASE for v,r in current.items() if r["machine_lift"]};existing={v+BASE for v,r in current.items() if r["semantic_model"]}
    delta=verify(data,text,symbols,a.inputs,names,BASE,machine,existing,a.workers)
    new={v-BASE for v in delta};union=prior|new
    assert new<=defined and not new&prior and len(union)==29869
    # Preserve the prior independently verified ledger, without rerunning it
    # or claiming a new whole-catalog audit.
    prior_rows=list(csv.DictReader(pinned(a.inputs/"delta"/"verified-delta.tsv",frontier.DELTA_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in prior_rows};assert len(ledger)==169 and not new&set(ledger)
    for va,d in delta.items():
        v=va-BASE;ledger[v]=dict(elf_va=f"{v:08x}",model=d["model"],native_compiled_cases=str(d["native_cases"]),conditional_objects=json.dumps(d["conditional_objects"],separators=(",",":")),callbacks=json.dumps(d["callbacks"],separators=(",",":")))
    assert len(ledger)==225 and sum(int(r["native_compiled_cases"]) for r in ledger.values())==5456
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        fields=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
        print("\t".join(fields),file=f)
        for v in sorted(ledger):
            values=[ledger[v][k] for k in fields];assert all("\t" not in x and "\n" not in x for x in values)
            print("\t".join(values),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=frontier.CATALOG,parent_inventory_sha256=frontier.INVENTORY_SHA,
                 parent_delta_artifact=frontier.DELTA,parent_delta_sha256=frontier.DELTA_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,
                 defined_dynamic_starts=len(defined),parent_modeled=29644,prior_verified_union_count=len(prior),
                 new_roots_this_run=len(new),new_native_compiled_cases_this_run=1792,verified_new_roots=len(ledger),verified_new_native_compiled_cases=5456,
                 lost_prior_roots=len(prior-union),duplicate_roots=len(prior&new),verified_union_count=len(union),
                 remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
