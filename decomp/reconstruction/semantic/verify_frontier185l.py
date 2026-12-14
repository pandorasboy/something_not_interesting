#!/usr/bin/env python3
"""Independent cumulative audit of two-string notification and avatar eligibility roots."""
import argparse,concurrent.futures,csv,hashlib,json,os,pathlib,subprocess,tempfile,time,types
import frontier185k as frontier
import two_string_notification_assignment as nt
import avatar_trail_eligibility as av
from ordered_tree_single_erase import lift,pinned
from verify_frontier185b import FIELDS,canonical
PINS=(
 ("notification-models","two_string_notification_assignment","1b96e137f798d6ea4ead8e5cd4243a0cd09162b775e83bb2beb9439f910521e8","fbc5971b956e7a1ff51540ba15c1827a726dd9dc4997ca8373edad2c5ae5104d","ebff1bc3588e08b77d7bc0a28c2c4b909bf8848ca8fa3f2e0e362cc506d8e4a2",6),
 ("avatar-trail","avatar_trail_eligibility","4ca74d12c67458ff47423cf8de3e7505318e69d1cacfd373bc7148c0e1e6e2d1","561898fc7b3b6384ed711f9b155ac82c91934dab51e548692d8e14a9ff066766","061debbc0e33e3763282a6fa46f119872e5e8849ff2c7fa1f7a9ebefd4c15719",2))
def read(i):
    return frontier.load(types.SimpleNamespace(catalog=i/"catalog",rank=i/"rank"/"scale-family-evidence.json",delta=i/"delta",prior=i/"prior",next_prior=i/"next-prior",latest=i/"latest",newest=i/"newest",assignment=i/"assignment",baseline=i/"baseline",notification=i/"notification",deque=i/"deque",vulkan=i/"vulkan",game=i/"game"/"game-render-state-inspection.json"))
def worker(job):
    i,pin=job;lane,stem,eh,fh,vh,count=pin;start=time.monotonic()
    data=(i/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);current,rank,prior,_,ledger=read(i)
    p=i/lane
    report=json.loads(pinned(p/(stem+"_evidence.json"),eh));fixture=pinned(p/(stem+"_fixtures.txt"),fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==16760067238 and report["source_delta_artifact"]==frontier.DELTA
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit_pending_compiled_comparison"] is True
    assert not report["structural_rejections"] and not report["rejected"]
    if lane=="notification-models":
        old=json.loads(pinned(i/"old-rank"/"scale-family-evidence.json",nt.sa.INSPECT_SHA))
        image,ds,raws=nt.derive(data,current,rank,prior,old)
        assert canonical(nt.inspect_custom(data,current))==json.loads(pinned(p/"custom_notification_inspection.json","ab637e16513d120e2ca24bc4922541726da7a0ab2c01c0b1473f6eca0808e056"))
        expected=set(nt.ROOTS)|set(nt.ROOTS.values())
        replay=lambda v,d,seed:nt.fixture(image,v,raws[v],d,seed,raws)
        model="TwoStringNotificationAssignmentModel::AssignEvent"
        objects=["original_noop_base_and_scalar_copy","two_ordered_actual_string_handle_atomic_assignments","initialized_shared_control_blocks_nonterminal_counts"]
    else:
        ds,raws=av.derive(data,current,rank,prior);expected=av.ROOTS
        replay=lambda v,d,seed:av.fixture(v,d,seed,raws)
        model="AvatarTrailEligibilityModel::CanEmit"
        objects=["initialized_receiver_and_optional_render_data","actual_finite_vector_length_closure","two_flag_predicate"]
    assert set(ds)==expected and len(ds)==count
    models={m["va"]:m for m in report["models"]};assert len(models)==len(report["models"])==count and set(models)==set(ds)
    lines=["gt403-"+stem.replace("_","-")+"-v1"];rows={}
    for v,d in sorted(ds.items()):
        assert v in symbols and frontier.eligible(current,prior,v)
        cases=[]
        for seed in range(32):
            vals,e=replay(v,d,seed)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        assert canonical(dict(va=v,descriptor=d,native_cases=32,case_evidence=cases))==models[v]
        rows[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks="[]")
    assert fixture==("\n".join(lines)+"\n").encode()
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier185l-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(p/(stem+"_fixtures.txt")),str(count)])==verdict
    print(f"{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();assert 1<=a.workers<=2
    current,_,prior,_,_=read(a.inputs);data=(a.inputs/"libgrowtopia.so").read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    _,symbols=lift.read_elf(data);defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(prior)==149 and not base&prior and prior<=defined
    old_rows=list(csv.DictReader(pinned(a.inputs/"vulkan"/"verified-delta.tsv",frontier.LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in old_rows};assert set(ledger)==prior and len(old_rows)==len(ledger)==149
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(a.inputs,p) for p in PINS]):
            for v,r in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new
                new[v]=r
    assert set(new)==set(nt.ROOTS)|set(nt.ROOTS.values())|av.ROOTS
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger);assert len(ledger)==157 and len(union)==30104 and union<=defined and not base&set(ledger)
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==5120
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=lift.SHA,parent_catalog_artifact=16760067238,parent_inventory_sha256=frontier.old.old.old.old.old.old.old.old.old.frontier.INVENTORY_SHA,prior_delta_artifact=frontier.DELTA,prior_delta_sha256=frontier.LEDGER_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=256,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=hashlib.sha256((a.out/"verified-delta.tsv").read_bytes()).hexdigest())
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
