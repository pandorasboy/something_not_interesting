#!/usr/bin/env python3
"""Replay 32 exact destructor roots, including explicit retained exclusions."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import bounded_destructor_chains as rm
from ordered_tree_single_erase import pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 (0,6,"62881ed53c923010b6052e810f409c69379059f10121b082c50419fffaae1b2d","a7db1ea6de1b9d3c9a02cc4f8837df29691ec0eca6bf6d0c315a0a3757398c08","ebff1bc3588e08b77d7bc0a28c2c4b909bf8848ca8fa3f2e0e362cc506d8e4a2"),
 (1,4,"1885e5e1494a5a8cd7536762c73803a4123dce25d009de77162faee4c3524e89","1b9c219f02e8ca6619164927108f07e5214d9f5e9d4ea3fb6349c7cf3972c5c5","807cf8498160fdbeea4db1c5a197a0ef67d9cc44733e67e497b84d297e02f8c1"),
 (2,15,"aea9b315bbb6f8a80bd4da47d4a06556bad4452e84deb4755b7ced025918ebe1","8eb9624fa4fd85538165d58c9af19ae7f8e0020f5e02a822e33a63dcaa5b859d","f1672cee63f299c262d1be5305e8c9eb16a9004d2b44c7213354c58229fd2cbc"),
 (3,7,"11c6e028684670c17e361700e88a37fec288400e6dbc23cf9782817bda28d297","527a3eadfab67aed85b2826f46e0161d8ca4d4287c2039ae422176df61c84464","0e8ef5e3dfb404e80ec6ee4ee209843eefcb36a818ec4c556c0518a81fc94453"),
)
def worker(job):
    i,pin=job;kind,count,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{kind}"
    report=json.loads(pinned(p/"bounded_destructor_chains_evidence.json",eh))
    fixture=pinned(p/"bounded_destructor_chains_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["source_delta_artifact"]==rm.DELTA
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit"]==0 and report["kind"]==kind and report["native_cases"]==32*count
    native,defined,base,ledger,rank=rm.read(i)
    data=(i/"libgrowtopia.so").read_bytes()
    image,ds,raws,rows,rejected=rm.derive(data,native,defined,base,ledger,rank,kind)
    assert canonical(rejected)==report["rejected"]
    assert {e["va"] for e in rejected}==(set(rm.EXCLUDED) if kind==2 else set())
    assert all(e.get("reason")=="unproved_primary_vtable" for e in rejected)
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==len(ds)==count and set(models)==set(ds)==rm.expected(kind)
    lines=["gt403-bounded-destructor-chains-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in defined and v not in base and v not in ledger
        cases=[]
        for seed in range(rm.CASES):
            vals,e=rm.fixture(image,v,raws[v],d,seed,raws)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=rm.model(v,d,raws[v],rows[v],cases)
        assert canonical(m)==models[v]
        objects=["initialized_disjoint_storage"]
        callbacks=[] if kind==3 else ["synthetic_free"]
        if kind==0:objects.extend(["bounded_sentinel_list_0_to_7_nodes","ordered_synthetic_free_no_lifetime","original_delete_wrapper"])
        elif kind==1:objects.extend(["concrete_primary_rtti_and_slot","owned_pointer_at_0x8","ordered_synthetic_free_no_lifetime","concrete_D0_receiver_release"])
        else:
            objects.extend(["concrete_primary_rtti_and_slot","original_nonvirtual_destructor_chain","exact_vptr_store_relocations"])
            if any(x.get("fde") for x in d["chain"]):objects.append("exact_nonexported_ret_FDE_dependency")
            if kind==2:objects.extend(["ordered_synthetic_free_no_lifetime","concrete_D0_receiver_release"])
        out[v]=dict(elf_va=f"{v:08x}",model=m["model"],native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(callbacks,separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==count
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185s-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bounded_destructor_chains_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/"bounded_destructor_chains_fixtures.txt"),str(count)])==verdict
    print(f"lane{kind}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=3)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=3
    native,defined,base,ledger,rank=rm.read(a.inputs);prior=set(ledger)
    old_bytes=pinned(a.inputs/"delta"/"verified-delta.tsv",rm.LEDGER_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    assert len(prior)==268 and len(base)==29947 and len(defined)==48120 and not base&prior and prior<=defined
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)==set.union(*(rm.expected(k) for k in range(4))) and len(new)==32
    assert not set(rm.EXCLUDED)&(base|prior|set(new))
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==300 and len(union)==30247 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==9696
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    new_lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(new_lines) and len(new_lines)==301
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INVENTORY_SHA,prior_delta_artifact=rm.DELTA,prior_delta_sha256=rm.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=1024,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
