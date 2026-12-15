#!/usr/bin/env python3
"""Independent frontier186i audit: rederive every exact deque closure,
replay and compare every case, compile independent models and preserve ledger."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_endpoint_families as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,7,16847539355,"2b129acabbc1102dcdc9cba67e1fb9d46eb9ea28d3092877595c5e34a44686b8","aa316b63566e734462041a9e85be9f3588f49ac3b721af631704777353e440c5","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (1,7,16848870198,"990cdd82da5fc0c7cac9150a90d3d199482aa149f1d390f5d1b221b2160d134d","95f8de06a988fac2093054c21499323fa562dcd8e8611adda174df6425f526e9","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (2,7,16846699896,"aeb45c0152330826002a6829de5179e38ef11646b06e1ee620db09f4468470d7","d43746cefe008f0b1e34f281ca3f0b80f79a59cbdb5933eab51bc5ccb3ac9996","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (3,7,16848535947,"f8823a5458f77962c11e9f9dd754f58d19618666b69e02565cbae620217ee3c8","d591faa493150ffdbf2d199bb48b7e2a8ce353d9f6af010a1e523df5bea91aa1","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (4,7,16847299824,"21abac1d244eef5a95864031548521352361d2130edb802cd0a5f0cf1a0b04c8","3a863bf0e11880032558382dfae897043449ee9852ce3560f1b3e4e2ebe6a46c","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (5,7,16847214870,"bc7a6f7a7a166273326ee2283c3f6f64618ba8b535bff635ae1d7cf9065973c9","4651041e6e973bdad5c5ee2ed6d1a825ee7c1af22ddf685f3cfb8a2a725314ee","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (6,7,16848695592,"fb49a184e7aae3659b76c23b1e86e11b9522ded19431641f0a2386ef5445668d","2dc0bdb9ef7cf1831d10de4c3bd51a10c9d3aa7a2b44563ece0f8be56883ab2c","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (7,7,16847494561,"0eefe352fb6eb88142063a60663ca4b92d43c72a5a221a33342dc3acbb193520","73d57051577acba8e27e39a9f4d536b4cbbe7392aadad3eeaa2e605cd10de061","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 (8,7,16847489630,"d144386347dfa5ee734dc93346f21819770a811057640d445d5afa157cb49480","6166437438ee3c83ff45769df229a64e1c55990f8940ba3bcd0bd22340da84f1","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_endpoint_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"deque_endpoint_fixtures.txt",fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} distinct roots, {32*count} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.dc.prior.jd.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models=set(report["models"])
    assert len(models)==len(report["models"])==count and models=={int(v) for v in report["descriptor"]["roots"]}
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in models for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186i-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_endpoint_evidence.json").read_bytes()==evidence
        assert (out/"deque_endpoint_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_endpoint_families_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_endpoint_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    names=("InsertRange","InsertDispatch","InsertEndpoint","ReserveFront","ReserveBack","NewFrontNodes","NewBackNodes")
    return {v:dict(elf_va=f"{v:08x}",model="DequeEndpointModel::"+names[report["descriptor"]["roots"][str(v)]],native_compiled_cases="32",conditional_objects="[]",callbacks="[]") for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=4
    current,base,ledger,rank,old=rm.read(i);prior=set(ledger)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"frontier"/"verified-delta.tsv",rm.PARENT_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    expected={v for row in rm.ROWS for v in row}-base-prior
    assert len(expected)==63
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.dc.prior.jd.EXCLUDED
                new[v]=row
    assert set(new)==expected and len(new)==63
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==184 and len(ledger)==247 and len(union)==30494 and union<=defined and not base&set(ledger) and not rm.dc.prior.jd.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==7904 and sum(int(r["native_compiled_cases"]) for r in new.values())==2016
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==248
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.dc.prior.jd.CATALOG,parent_inventory_sha256=rm.dc.prior.jd.INV_SHA,prior_delta_artifact=rm.PARENT,prior_delta_sha256=rm.PARENT_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),native_source_delta_artifact=rm.PARENT,full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=2016,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.dc.prior.jd.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
