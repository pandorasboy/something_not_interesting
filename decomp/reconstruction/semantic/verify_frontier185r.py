#!/usr/bin/env python3
"""Replay and independently compile the 185r renderer roots; preserve the prior ledger."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import renderer_bucket_curve as rm
from ordered_tree_single_erase import pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 (0,10,"923c07ddb91189493c1f51229e7e56038dd7250b2fe74e7f87b92ae691f33998","3860aa1974c68507c1a3ced9eb42d2c59f5b1090cb2b9010e6aca3fbb1eb9a55","1d47a55b29a6fd003368d7ac046dc212b6bb6cce56f9d3404bbae06e06a66a32"),
 (1,10,"a5f15fa7f08404df8f50ce2e5bf7db87a8e1eb47e55316675b5157435f5e9eb7","50a441587edb9efe9e4d23256c7cc8641f0f416391f236a429dc298e52585cc6","1d47a55b29a6fd003368d7ac046dc212b6bb6cce56f9d3404bbae06e06a66a32"),
 (2,4,"1e645150103e0518dd079d0a2990595c332c6c6795620d538e94f87d7b431879","0808cd8833fb448677fc9f5fdf1b26ac9a087bde99aa1ed2b6c54693e9dc32e8","807cf8498160fdbeea4db1c5a197a0ef67d9cc44733e67e497b84d297e02f8c1"),
)
def worker(job):
    i,pin=job;kind,count,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{kind}"
    report=json.loads(pinned(p/"renderer_bucket_curve_evidence.json",eh))
    fixture=pinned(p/"renderer_bucket_curve_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["source_delta_artifact"]==rm.DELTA
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit"]==0 and report["kind"]==kind and not report["rejected"] and report["native_cases"]==32*count
    native,defined,base,ledger,rank,old=rm.read(i)
    data=(i/"libgrowtopia.so").read_bytes()
    image,ds,raws,rows,common=rm.derive(data,native,defined,base,ledger,rank,old,kind)
    assert canonical(common)==report["common"] and len(ds)==count
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==count and set(models)==set(ds)==rm.ROOTS[kind]
    lines=["gt403-renderer-bucket-curve-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in defined and v not in base and v not in ledger
        cases=[]
        for seed in range(rm.CASES):
            vals,e=rm.fixture(image,v,raws[v],d,seed,raws,common)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,name=rows[v]["name"],descriptor=d,body_sha256=rm.digest(raws[v]),words=[f"{w:08x}" for w, in rm.struct.iter_unpack("<I",raws[v])],native_cases=32,case_evidence=cases,model="RendererBucketCurveModel::Destroy")
        assert canonical(m)==models[v]
        objects=["concrete_primary_rtti_and_slot","initialized_disjoint_owned_storage","ordered_synthetic_free_no_lifetime"]
        callbacks=["synthetic_free"]
        if kind==2:
            objects.extend(["exact_embedded_curve_vptr_relocations","optional_owned_pointers:0x70,0x40","concrete_D0_receiver_release"])
        else:
            objects.extend(["original_generic_avatar_base_and_tree_closure","bounded_hash_node_chain","inline_or_heap_bucket_storage",f"bucket_layout:{hex(d['bucket_offset'])}","exact_bucket_zero_fill_and_head_count_reset"])
            callbacks.append("synthetic_memset")
        out[v]=dict(elf_va=f"{v:08x}",model=m["model"],native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==count
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185r-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"renderer_bucket_curve_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/"renderer_bucket_curve_fixtures.txt"),str(count)])==verdict
    print(f"lane{kind}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=3
    native,defined,base,ledger,rank,old=rm.read(a.inputs);prior=set(ledger)
    old_bytes=pinned(a.inputs/"delta"/"verified-delta.tsv",rm.LEDGER_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    assert len(prior)==244 and len(base)==29947 and len(defined)==48120 and not base&prior and prior<=defined
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)==set.union(*rm.ROOTS.values()) and len(new)==24
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==268 and len(union)==30215 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==8672
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    new_lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(new_lines) and len(new_lines)==269
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INVENTORY_SHA,prior_delta_artifact=rm.DELTA,prior_delta_sha256=rm.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=768,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
