#!/usr/bin/env python3
"""Third independent incremental audit on full catalog184. Replay 78 new
roots, independently compile and compare their models, and prove disjointness
against the pinned 225-root cumulative ledger. No historical replay claim.
"""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,subprocess,tempfile,time
import frontier184b as frontier
import frontier184 as first
import container_frontier as containers
import renderer_dispatch_frontier as renderer
from ordered_tree_single_erase import lift,pinned
BASE=0x100000
PINS=(
 ("delete","container_frontier",19,0,"ffbf802b4889b2b3d1d45d841da8336d606bc6724563cbac2f6038b3c4604c7b","bc52b809a449b70a75d1c6591e87e6113792476d6cc23cb3b58b22ce285415d8","15df02e8e49c145954d83c6fa38d15dd6cac12f60fdf8fba2baa4157fe6e76ac"),
 ("cache","container_frontier",11,1,"60f29e0a69a3d9d89680f12cea527141c22ac15865bb6f24ea42cb584ed11e8a","f9d922498483a94fb357e7a3f187666353dabe031b03bdc725477370aed6b4b1","fa6dbc7b02c7d9d24944090fb3e9593503a524eb517b9c5f0286b52c0e2c115a"),
 ("destroy","container_frontier",9,2,"6dea80bb71e7de0287aabec3778c79a2597fab6d6796e12f16bc4a5227d967ad","1d72ee13cb243a20516765552557829787c46753f01f197bc32b24c3500cfde1","492ff1b84c008c63b4a960b955fedbd138091c65ad7bf89474db824358e7a6e1"),
 ("push","container_frontier",16,3,"2cedfccd57cf10ae92f0cb719d74c75c9e61419dbbd23947b2d7adb57985e4b9","32464794f177f7e6aaf2f0aeb85d3b5e3436892668cb9894e0539a07679a6aad","f2572e457c35efcebc68ecce46d72fc0b03d9774635f54d925b831469163ee74"),
 ("end-always","renderer_dispatch_frontier",9,0,"6ee83fce51d6db3ba92ac26e7a14c6df7a0408e44df68f824001b6887cf58b8c","c3ad888478a8acc8a31de2e188dfa11bb986541896e239b7c927eb8443c8ee5e","492ff1b84c008c63b4a960b955fedbd138091c65ad7bf89474db824358e7a6e1"),
 ("end-nonnull","renderer_dispatch_frontier",7,1,"93e139b9be0e34d1b0de5b358070087623dad518fe2a182bc18935538efe0c34","85d2e921c5a91a4f742d9e28bcfbb89432de0fbacb07fda2467a1ea6ca4cb1c6","0e8ef5e3dfb404e80ec6ee4ee209843eefcb36a818ec4c556c0518a81fc94453"),
 ("factory","renderer_dispatch_frontier",7,2,"a524b9b3f1593867ecbde5f846c3220d936357a1819288d46e9ba0d0cd4a6c45","0148c52bb97298d59b3076609539759fd52389d96afa5940b573d8353320d51e","0e8ef5e3dfb404e80ec6ee4ee209843eefcb36a818ec4c556c0518a81fc94453"),
)
def canonical(x):return json.loads(json.dumps(x))
def read_frontier(inputs):
    return frontier.load(inputs/"catalog",inputs/"old-delta",inputs/"delta",inputs/"rank"/"scale-family-evidence.json")
def metadata(lane,d):
    specs={
      "delete":("ContainerFrontier::Delete",["initialized_pointer_reference","original_null_store_and_freeMemory_reference_closure","typed_nonthrowing_destructor_and_free_boundaries"]),
      "cache":("ContainerFrontier::Cache",["initialized_disjoint_or_self_assignment","original_SpaceId_and_AsyncResultInternal_wrappers_and_trailing_16_byte_copy","supplied_typed_Guid_and_AsyncResult_snapshots"]),
      "destroy":("ContainerFrontier::Destroy",["initialized_finite_deque_iterator_range","original_iterator_increment_set_node_and_comparison_closure","synthetic_nonthrowing_element_destroy"]),
      "push":("ContainerFrontier::Push",["nonempty_deque_finish_block_boundary_and_capacity_fit","original_reserve_allocate_node_buffer_size_set_node_closure","typed_successful_allocate_and_construct_snapshot_no_reallocation"]),
      "end-always":("RendererDispatchFrontier::End",["concrete_primary_receiver_RTTI_and_slot_relocation","original_base_store_unconditional_tail_dispatch","target_entry_only"]),
      "end-nonnull":("RendererDispatchFrontier::End",["concrete_primary_receiver_RTTI_and_slot_relocation","original_null_guard_and_nonnull_store_tail_dispatch","target_entry_only"]),
      "factory":("RendererDispatchFrontier::Factory",["eight_byte_definition_object_and_sret","original_operator_new_success_closure_and_exact_GOT_vtable_RTTI","synthetic_malloc_no_real_lifetime"]),
    }
    model,objects=specs[lane]
    callbacks=["synthetic_typed_boundary:"+str(e["kind"])+":"+hex(e["body"]["va"]) for _,e in d.get("boundaries",[])]
    if lane.startswith("end-"):callbacks=["concrete_virtual_target_entry:"+hex(d["dispatch_slot"]["target_va"])]
    if lane=="factory":callbacks=["synthetic_malloc:8_bytes"]
    return dict(model=model,native_cases=32,conditional_global=False,conditional_objects=sorted(objects),callbacks=sorted(set(callbacks)),
                game_state_immutable=lane=="factory" or lane.startswith("end-"),guarded_fp_semantic=False,fp_domain="",
                game_state_local_closure=True,**{"conditional_"+lane.replace("-","_"):True})
def worker(job):
    inputs,pin=job;lane,stem,count,kind,eh,fh,vh=pin;start=time.monotonic()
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
    assert report["group"]==lane
    if stem=="container_frontier":
        ds,excluded=containers.derive(data,rank,current,lane);assert not excluded
        replay=containers.replay
    else:
        image,ds,raw,excluded=renderer.derive(data,rank,current,lane);assert not excluded
        replay=lambda d,seed:renderer.replay(image,d,seed,raw)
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
        args.append(str(kind))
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
    assert len(out)==78 and sum(d["native_cases"] for d in out.values())==2496
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();current,_=read_frontier(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();text,symbols=lift.read_elf(data)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    prior={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(prior)==29869
    names={v+BASE:r["name"] for v,r in current.items()};machine={v+BASE for v,r in current.items() if r["machine_lift"]};existing={v+BASE for v,r in current.items() if r["semantic_model"]}
    delta=verify(data,text,symbols,a.inputs,names,BASE,machine,existing,a.workers)
    new={v-BASE for v in delta};union=prior|new
    assert new<=defined and not new&prior and len(union)==29947
    # Preserve the prior independently verified ledger, without rerunning it
    # or claiming a new whole-catalog audit.
    prior_rows=list(csv.DictReader(pinned(a.inputs/"delta"/"verified-delta.tsv",frontier.DELTA_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in prior_rows};assert len(ledger)==225 and not new&set(ledger)
    for va,d in delta.items():
        v=va-BASE;ledger[v]=dict(elf_va=f"{v:08x}",model=d["model"],native_compiled_cases=str(d["native_cases"]),conditional_objects=json.dumps(d["conditional_objects"],separators=(",",":")),callbacks=json.dumps(d["callbacks"],separators=(",",":")))
    assert len(ledger)==303 and sum(int(r["native_compiled_cases"]) for r in ledger.values())==7952
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        fields=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
        print("\t".join(fields),file=f)
        for v in sorted(ledger):
            values=[ledger[v][k] for k in fields];assert all("\t" not in x and "\n" not in x for x in values)
            print("\t".join(values),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=frontier.CATALOG,parent_inventory_sha256=first.INVENTORY_SHA,
                 parent_delta_artifact=frontier.DELTA,parent_delta_sha256=frontier.DELTA_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,
                 defined_dynamic_starts=len(defined),parent_modeled=29644,prior_verified_union_count=len(prior),
                 new_roots_this_run=len(new),new_native_compiled_cases_this_run=2496,verified_new_roots=len(ledger),verified_new_native_compiled_cases=7952,
                 lost_prior_roots=len(prior-union),duplicate_roots=len(prior&new),verified_union_count=len(union),
                 remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
