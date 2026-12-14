#!/usr/bin/env python3
"""Independent cumulative incremental185c audit of concrete D0 closures."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import renderer_deleting_frontier as renderer
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical,row
PINS=(
 (1,13,"67b978d2851bc6b4d96a64b4728075687db6f0d0b8fdf3ffe5a1c8728703ce16","f7ca0504aac485dfa365f4254d744f9be375f3acbbbe07a8bc56d04bafbca38c","4b75a81adea498ac41cde5c7bee816b9714bf3b1b471dd00f37d29f4796cd58e"),
 (2,12,"8f21f1646825653b18da7d7bcbfe9e5f7ff67c304acef975fdbbcf68a284e672","e74df182edf01db1989824b9147126d73015e33ed26ffa1c337d3773ca34e9ec","4a9137cb013fe9be114e8bbbf7ce532f52d059d8250103735ce6b169cab42c3d"),
)
STEM="renderer_deleting_frontier"
def read(i):
    return renderer.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",game=i/"game"/"game-render-state-inspection.json",prior=i/"prior",old_rank=i/"old-rank"/"scale-family-evidence.json"))
def worker(job):
    i,pin=job;kind,count,eh,fh,vh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,old=read(i)
    p=i/f"renderer-{kind}";report=json.loads(pinned(p/(STEM+"_evidence.json"),eh));fixture=pinned(p/(STEM+"_fixtures.txt"),fh);legacy_verdict=pinned(p/"compiled-native-result.txt",vh)
    # First lane executable enforced 32 distinct cases per root, but retained
    # the inherited 16*roots display multiplier. Pin that exact historical
    # text; the independently recompiled corrected executable must emit 32.
    assert legacy_verdict==f"{count} independent avatar-extra-deleting-families models, {16*count} conditional native/compiled comparisons\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==renderer.frontier.frontier.CATALOG and report["source_delta_artifact"]==renderer.PRIOR and report["inspection_artifact"]==renderer.frontier.frontier.RANK
    assert report["kind"]==kind and report["coverage_credit"]==0 and report["native_cases"]==count*32 and not report["structural_rejections"] and not report["rejected"]
    image,ds,raws,rows,common,extra,excluded=renderer.derive(data,current,rank,prior,old,kind)
    assert len(ds)==count and not excluded and canonical(common)==report["common"] and canonical(extra)==report["extra"]
    models={m["va"]:m for m in report["models"]};assert len(models)==len(report["models"])==count and set(models)==set(ds)
    lines=["gt403-renderer-deleting-frontier-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in symbols and renderer.frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=renderer.fixture(image,v,raws[v],d,seed,raws,common,extra)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,name=rows[v]["name"],body_sha256=renderer.digest(raws[v]),descriptor=d,model="RendererDeletingFrontierModel::Destroy",native_cases=32,case_evidence=cases)
        assert canonical(m)==models[v],hex(v)
        objects=["concrete_primary_rtti","initialized_disjoint_owned_storage_and_acyclic_tree","original_generic_avatar_base_and_tree_closure","ordered_synthetic_free_no_lifetime"]
        objects+=["exact_secondary_rtti_slot_and_negative_296_receiver_adjustment"] if kind==1 else ["original_transform_resource_clear_and_replacement_sprite_base"]
        out[v]=row(v,m["model"],objects,["synthetic_free"])
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==count
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-renderer-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(STEM+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(STEM+"_fixtures.txt")),str(count)])==f"models={count} comparisons={32*count}\n".encode()
    print(f"renderer kind {kind}: {count} roots / {count*32} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==64 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"prior"/"verified-delta.tsv",renderer.PRIOR_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==64
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert len(new)==25
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==89 and len(union)==30036 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2848
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=renderer.frontier.frontier.CATALOG,parent_inventory_sha256=renderer.frontier.frontier.INVENTORY_SHA,prior_delta_artifact=renderer.PRIOR,prior_delta_sha256=renderer.PRIOR_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=800,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
