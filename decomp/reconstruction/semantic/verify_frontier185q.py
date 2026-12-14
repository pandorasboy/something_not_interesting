#!/usr/bin/env python3
"""Independent cumulative audit of additional concrete destructors and BGFX discard."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185p as frontier
import renderer_owned_extra as rm
import bgfx_discard_wrappers as bg
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 (0,"five-members","renderer_owned_extra",5,"8354c1dc9d2d7320197c010783ebee002670e6de4bfe52e0de1cb0f7e65cb0e2","75400de75c943e162671973d5ccd41aecb2d2a8de01f7cd49cae7bd5d5770594","88decc0322577ab6e3916933459d486737e45d7be94a3058f4c12078db11a7ce"),
 (1,"state","renderer_owned_extra",7,"df27ea0f0e9dc0d1e027737ec0edd8af8d4b2b07c5152f9ad3aedb44f1891aef","fdbc7656405f3f02b864f6fdd2e2def5b6697653266bb981e7a0a1fa28921462","0e8ef5e3dfb404e80ec6ee4ee209843eefcb36a818ec4c556c0518a81fc94453"),
 (2,"discard","bgfx_discard_wrappers",2,"6c6ce0c92202b20971b133c38a7a2d7ce7ee67cad110dd7dcd749a64e060bcf6","402a16d6fb6c52a67ec6633df24c093e262af15ea742ea0451e0709ea3a688dd","061debbc0e33e3763282a6fa46f119872e5e8849ff2c7fa1f7a9ebefd4c15719"),
)
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",latest=i/"latest",newest=i/"newest",assignment=i/"assignment",baseline=i/"baseline",notification=i/"notification",deque=i/"deque",vulkan=i/"vulkan",two_string=i/"two-string",two_deque=i/"two-deque",custom=i/"custom",final_deque=i/"final-deque",layouts=i/"layouts",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;kind,lane,stem,count,eh,fh,vh=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["inspection_artifact"]==16749673188 and not report["structural_rejections"] and not report["rejected"]
    if kind<2:
        assert report["kind"]==kind and report["coverage_credit"]==0 and report["native_cases"]==32*count
        old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",rm.av.INSPECT_SHA))
        image,ds,raws,rows,common,extra,excluded=rm.derive(data,current,rank,prior,old,kind)
        assert not excluded and canonical(common)==report["common"] and canonical(extra)==report["extra"]
        replay=lambda v,d,seed:rm.fixture(image,v,raws[v],d,seed,raws,common,extra)
        model="RendererOwnedExtraModel::Destroy"
    else:
        assert report["coverage_credit_pending_compiled_comparison"] is True
        ds,raws=bg.derive(data,current,rank,prior)
        replay=lambda v,d,seed:bg.fixture(v,d,seed,raws)
        model="BgfxDiscardWrappersModel::Discard"
    assert len(ds)==count
    models={m["va"]:m for m in report["models"]};assert len(models)==len(report["models"])==count and set(models)==set(ds)
    lines=["gt403-"+stem.replace("_","-")+"-v1"];out={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=replay(v,d,seed)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,descriptor=d,native_cases=32,case_evidence=cases)
        if kind<2:
            m.update(name=rows[v]["name"],body_sha256=rm.digest(raws[v]),model=model)
            objects=["concrete_primary_rtti_and_slot","initialized_disjoint_owned_pointers:"+",".join(hex(f) for f in d["fields"]),"ordered_synthetic_free_no_lifetime","original_generic_avatar_base_and_tree_closure" if kind==0 else "concrete_D0_receiver_release"]
            callbacks=["synthetic_free"]
        else:
            objects=["direct_bss_context_pointer","initialized_encoder_pointer_at_0x3d8","actual_encoder_discard_reset_closure","exact_immutable_40_byte_literals","sixteen_binding_records"]
            callbacks=[]
        assert canonical(m)==models[v]
        out[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(callbacks,separators=(",",":")))
    assert fixture==("\n".join(lines)+"\n").encode() and len(out)==count
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185q-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),str(count)])==verdict
    print(f"{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==230 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"layouts"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==230
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)=={0x107dd44,0x1115d28,0x111da74,0x1120650,0x119fe68,0x108f78c,0x109a0fc,0x10a4acc,0x10ef5dc,0x111a20c,0x1209b98,0x12130d8,0x16cc970,0x16d0c90}
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==244 and len(union)==30191 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==7904
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.old.old.old.old.old.old.old.old.old.old.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=448,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
