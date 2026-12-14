#!/usr/bin/env python3
"""Fast, independently verified delta on top of full catalog 184.
Every new root is re-derived from the exact ELF, every original case replayed,
every fixture and compiled verdict checked, and all old roots retained.
The delta is NOT a rerun of historical catalog proofs. Full audit stays separate.
"""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,subprocess,tempfile,time
import ordered_tree_insert_remaining as remaining
import ordered_tree_insert_forward as forward
import destructor_dispatch as dispatch
from ordered_tree_single_erase import lift,pinned,SUMMARY_SHA as OLD_SUMMARY,INVENTORY_SHA as OLD_INVENTORY

# folder, lane, roots, seeds, exact evidence, fixture, compiled verdict
PINS=(
 ("insert-remaining","insert",60,32,
  "bfb6529804e1d01218e438217e04cd3b352ab3e32be3cb271bb9d7462032a89d",
  "a72319a12fd6e3cb9416da71301ee078d7925c87e6de3ebee4af72289fdb10e3",
  "89183fa8b36cde1b23f098e2b7a14ba8561eebc5e0c9a5c9ff3906ac8fa881c8"),
 ("dispatch-owned","owned",34,16,
  "2cccb89d2ee7537e526643a8690f791e6a2a67d5f640f014554e6c0d3c33332c",
  "34c872f7ff97d1cb9f3229ee78652e01a09982864941514dbe31c177a2502fe3",
  "36183e8011980acf668b1876a0dea7076d4399b4bf8cea3627897d5575e37f69"),
 ("dispatch-member16","member16",25,16,
  "342da220edc978b85deb202463096c10e35c61b80f63f55c3e4819ac376658a3",
  "ac5dc12c49f0c4bb53e4d2f4d20123d732babcfae4a676c04dbc7db4c904a9ee",
  "cf3de5437c554ed5ef171a30d4dbf1214a2ca97a5fdfa79c5287b1e7cec3b71a"),
 ("dispatch-member8","member8",29,16,
  "e5eee0c988758183955b85329857d8263bab76b2bf15fd8bd4b3e7415eec35c9",
  "3d491b87da2526184610a15f9a0b6d606182e579be637e536083ba86420767c6",
  "77f759da48feba4c11622fdcff3be4560d8ff877ea41a6dc751e2ceff024ede5"),
 ("dispatch-member32","member32",21,16,
  "21fbdf832054fa3355ec22c0bd42c7498a65c1bfdd7fba31f4806878a43ed051",
  "0cff428fee3d103fc868e6d2df45d439cde367254686a974bb76f5b0b2af1ddc",
  "e5e5dbcc4e20413700838b86517f08d2940b1e010953c1a11af88dee396f3e8e"),
)
BASE=0x100000
def canonical(x):return json.loads(json.dumps(x))
def read_rows(p,sha):
    raw=pinned(p,sha)
    values=list(csv.DictReader(io.StringIO(raw.decode()),delimiter="\t"))
    rows={int(r["elf_va"],16):r for r in values};assert len(rows)==len(values)
    return rows
def defined(rows):return {v for v,r in rows.items() if r["defined_symbol"]=="1"}
def modeled(rows):return {v for v in defined(rows) if rows[v]["machine_lift"] or rows[v]["semantic_model"]}
def parent(inputs):
    before=inputs/"post-184-baseline"
    summary=json.loads(pinned(before/"catalog-summary.json",dispatch.SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["defined_dynamic_starts"]==48120 and summary["unique_modeled_dynamic_starts"]==29644
    rows=read_rows(before/"native-functions.tsv",dispatch.INVENTORY_SHA)
    assert len(defined(rows))==48120 and len(modeled(rows))==29644
    return rows

def worker(job):
    inputs,pin=job;folder,lane,count,seeds,eh,fh,vh=pin
    began=time.monotonic();is_insert=lane=="insert"
    data=(inputs/"libgrowtopia.so").read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    baseline=parent(inputs)
    rank=json.loads(pinned(inputs/"scale-family-inspection"/"scale-family-evidence.json",dispatch.RANK_SHA))
    p=inputs/folder;stem="ordered_tree_insert_remaining" if is_insert else "destructor_dispatch"
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
    fixture=pinned(p/(stem+"_fixtures.txt"),fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={count*seeds}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["inspection_artifact"]==16609809024
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["structural_rejections"] and not report["rejected"]
    if is_insert:
        old=inputs/"post-183-baseline"
        summary=json.loads(pinned(old/"catalog-summary.json",OLD_SUMMARY))
        assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29566
        rows=read_rows(old/"native-functions.tsv",OLD_INVENTORY)
        assert defined(rows)==defined(baseline) and len(modeled(rows))==29566 and modeled(rows)<=modeled(baseline)
        assert report["source_catalog_artifact"]==16737820884
        desc,excluded=remaining.derive(data,rank,rows)
        assert not excluded and report["separate_optimized_string_entries"]==[0x122a328,0x122b01c]
        magic="gt403-ordered-tree-insert-forward-v1"
    else:
        assert report["source_catalog_artifact"]==dispatch.CATALOG and report["group"]==lane
        desc,excluded,deferred=dispatch.derive(data,rank,baseline,lane)
        assert not excluded and canonical(deferred)==report["deferred"]
        assert {e["va"] for e in deferred}==(dispatch.DEFERRED_DIRECT if lane=="member8" else set())
        magic="gt403-destructor-dispatch-v1"
    models={m["root"]:m for m in report["models"]}
    assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
    assert len(report["cases"])==count*seeds
    prior=modeled(baseline);out={};lines=[magic];k=0
    for v,d in sorted(desc.items()):
        assert v in symbols and v in baseline and baseline[v]["defined_symbol"]=="1" and v not in prior
        assert canonical(d)==models[v],(folder,hex(v),"descriptor")
        for seed in range(seeds):
            e=forward.replay(d,seed) if is_insert else dispatch.fixture(d,seed)
            assert e["va"]==v and e["seed"]==seed
            assert canonical(e)==report["cases"][k],(folder,hex(v),seed)
            k+=1
            lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
        if is_insert:
            model="OrderedTreeInsertForward::Apply"
            objects=["bounded_initialized_ordered_tree","original_tree_position_and_iterator_fde_closure",
                     "synthetic_strict_order_comparator","synthetic_insertion_snapshot_not_actual_lifetime"]
            callbacks=["synthetic_defined_comparator:"+hex(d["compare"]),"synthetic_defined_insert:"+hex(d["insert"])]
        else:
            model="DestructorDispatch::Apply"
            objects=["initialized_bounded_receiver","original_null_guard_and_ordered_destroy_delete_calls" if lane=="owned" else "original_member_address_arithmetic_and_ordered_destroy_calls",
                     "nonthrowing_nonmutating_typed_boundaries_no_lifetime_or_unwind"]
            callbacks=["synthetic_defined_destructor_or_delete:"+hex(t["va"]) for t in d["targets"]]
        out[v]=dict(model=model,native_cases=seeds,conditional_global=False,conditional_objects=sorted(objects),
                    callbacks=callbacks,game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
                    game_state_local_closure=True,**{"conditional_"+stem:True})
    assert fixture==("\n".join(lines)+"\n").encode()
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    test="ordered_tree_insert_forward_native.cpp" if is_insert else "destructor_dispatch_native.cpp"
    with tempfile.TemporaryDirectory(prefix="gt403-delta-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-Wall","-Wextra","-Wpedantic","-Werror",
                        "-I",str(reconstruction/"include"),str(reconstruction/"tests"/test),"-o",str(exe)],check=True)
        args=[str(exe),str(p/(stem+"_fixtures.txt")),str(count)]
        if not is_insert:args.append(str(list(dispatch.GROUPS).index(lane)))
        assert subprocess.check_output(args)==verdict
    print(f"{folder}: {count} roots / {count*seeds} native/compiled comparisons in {time.monotonic()-began:.2f}s",flush=True)
    return out

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing,workers=4):
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    assert data==(inputs/"libgrowtopia.so").read_bytes()
    assert lift.read_elf(data)==(text,symbols)
    assert rank==json.loads(pinned(inputs/"scale-family-inspection"/"scale-family-evidence.json",dispatch.RANK_SHA))
    baseline=parent(inputs)
    assert base==BASE and 1<=workers<=4
    out={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        for lane in pool.map(worker,[(inputs,p) for p in PINS]):
            for v,d in lane.items():
                a=v+base
                assert v in symbols and names[a]==baseline[v]["name"]
                assert a not in machine_rows and a not in existing and a not in out
                out[a]=d
    assert len(out)==169 and sum(r["native_cases"] for r in out.values())==3664
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic()
    rows=parent(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();text,symbols=lift.read_elf(data)
    rank=json.loads(pinned(a.inputs/"scale-family-inspection"/"scale-family-evidence.json",dispatch.RANK_SHA))
    names={v+BASE:r["name"] for v,r in rows.items()}
    machine={v+BASE for v,r in rows.items() if r["machine_lift"]}
    existing={v+BASE for v,r in rows.items() if r["semantic_model"]}
    delta=verify(data,text,symbols,a.inputs,rank,names,BASE,machine,existing,a.workers)
    new={a-BASE for a in delta};old=modeled(rows);union=old|new
    assert not old&new and union<=defined(rows) and len(union)==29813
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("elf_va\tmodel\tnative_compiled_cases\tconditional_objects\tcallbacks",file=f)
        for va,d in sorted(delta.items()):
            print(f"{va-BASE:08x}\t{d['model']}\t{d['native_cases']}\t{json.dumps(d['conditional_objects'],separators=(',',':'))}\t{json.dumps(d['callbacks'],separators=(',',':'))}",file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=dispatch.CATALOG,parent_inventory_sha256=dispatch.INVENTORY_SHA,
                 source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,
                 defined_dynamic_starts=len(defined(rows)),parent_modeled=len(old),verified_new_roots=len(new),
                 verified_new_native_compiled_cases=sum(d["native_cases"] for d in delta.values()),
                 lost_prior_roots=len(old-union),duplicate_roots=len(old&new),verified_union_count=len(union),
                 remaining=len(defined(rows)-union),elapsed_seconds=round(time.monotonic()-start,2),
                 delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
