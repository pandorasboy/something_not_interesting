#!/usr/bin/env python3
"""Independent cumulative audit of concrete owned-member renderer D1/D2 and D0."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185e as frontier
import renderer_owned_member as rm
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 (0,"renderer-base","9fa0180e870914fae28ddfa6541e4ad66c8053c607e0aa9142a20ea56cf4883c","fd7a563b4276fea851e1e6d95c4d0dc8e57da847bc266bb7fb0edfea907f3191"),
 (1,"renderer-deleting","f0095bfbf9a49e484f2d44b8965762379205e0c41379cc9d75d0fd53839c4ebe","ac8be4718ec207d06ab115f17a7285118ce8d5d7937cc0cf87cf829200423162"),
)
VERDICT="6ba4e0941516d880006a65f2cf921e0eea66e69275295eded3fe55c7613873df"
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",latest=i/"latest",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;kind,lane,eh,fh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane;stem="renderer_owned_member"
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",VERDICT)
    assert verdict==b"models=14 comparisons=448\n"
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["inspection_artifact"]==16749673188 and report["kind"]==kind and report["coverage_credit"]==0 and report["native_cases"]==448
    assert not report["structural_rejections"] and not report["rejected"]
    old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",rm.av.INSPECT_SHA))
    image,ds,raws,rows,common,extra,excluded=rm.derive(data,current,rank,prior,old,kind)
    assert not excluded and len(ds)==14 and canonical(common)==report["common"] and canonical(extra)==report["extra"]
    models={m["va"]:m for m in report["models"]};assert len(models)==len(report["models"])==14 and set(models)==set(ds)
    lines=["gt403-renderer-owned-member-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=rm.fixture(image,v,raws[v],d,seed,raws,common,extra)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,name=rows[v]["name"],body_sha256=rm.digest(raws[v]),descriptor=d,model="RendererOwnedMemberModel::Destroy",native_cases=32,case_evidence=cases)
        assert canonical(m)==models[v]
        objects=["concrete_primary_rtti_and_slot","original_generic_avatar_base_and_tree_closure","initialized_disjoint_owned_pointer_at_0x128","ordered_synthetic_free_no_lifetime","deleting_D0" if kind else "nondeleting_D1_D2"]
        out[v]=dict(elf_va=f"{v:08x}",model=m["model"],native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(["synthetic_free"],separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==14
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185f-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),"14"])==verdict
    print(f"{lane}: 14 roots / 448 comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==95 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"latest"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==95
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={0x100b448,0x101baa4,0x101cca4,0x101dd18,0x1024ddc,0x10a1988,0x10e0248,0x10fb880,0x11024b4,0x1111d90,0x111ced4,0x11c6c48,0x11f917c,0x11fc9cc,0x100b484,0x101bae0,0x101cce0,0x101dd54,0x1024e18,0x10a19c4,0x10e0284,0x10fb8bc,0x11024f0,0x1111dcc,0x111cf10,0x11c6c84,0x11f91b8,0x11fca08}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==123 and len(union)==30070 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==4032
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=896,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
