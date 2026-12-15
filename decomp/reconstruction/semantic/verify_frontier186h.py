#!/usr/bin/env python3
"""Independent frontier186h audit: rederive every exact deque closure,
replay and compare every case, compile independent models and preserve ledger."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_construction_families as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,8,16846153929,"5d141a1489083c9be1cf37f26364adb45cba8d76064b82b3e8cc06d56e43aec5","fea8f7f1a2104292bd184aed105ec55a18184284c08bb4fdd1ab71f7ed61641f","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
 (1,5,16847547581,"909dbba8a8df77a1f7086bb56ea13c0f40a3c87dbe3a2265190cb942b138147f","eacdc89fcf6a2dafdea3e040e9bc2d3bd1fe02a7000ca82a9fcf715302b3172f","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (2,5,16847986025,"77e69fa4c34b67eaab2d4562d1e3989b811d05fc0e939a7fd1818835801014b4","a8e6e6cea632d094a50f808d76fd85437d3f063ef5daa1982be2ed844bd5413d","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (3,8,16846413874,"85e7a9ce578a97a6a095b1e4b2699fc58e21b1f8b5e429e40b50772bb7a9b3e7","a9db4f181362f24c83d089f7dc4a44c926c297fc5d09a93efcad07ae5878b3fd","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
 (4,8,16847597611,"856a3fb3e69785f736d4cb770556a4bf2130a3e430f8904e2ceef4c9aafb1b55","a0b14c834a4dbf365a6372805bb049fdca396388a32e01ba9af9466b9de3f717","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
 (5,5,16847986047,"0208c9992324059fa006b2ee9004908fb463f956d07dc1f2a333c4ee07b5c908","90df84a29b911008bac6182a605653ad4fe523198424f1939c5d9c93aea5dfe0","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (6,8,16847158281,"84179a0c8d0e3e3ba25291bb58826ec58f28c8e47c4fe667cdf2680ad79a0b48","90502fee53c7163d3060747f4c36e8b41af8dbec2ca2b7315cea2faae61be8be","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
 (7,8,16848185268,"34b300bd8438a1233774cbba1d32aab155670ed45b4092163d38a909db66b047","becce7272bc4f4f9cebe950a422ccee1cf0eb1d0ed872d798cd0ad9d1a2d99b0","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
 (8,8,16848245641,"e900d833de05fc05e74433f05444e4d5f3cdd2f1b05b9a823672d79bb754c9cd","b60c00ccab81d25a62a61da50160ad5d9dca75f5054d3fe31401e09b0c0976c0","43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_construction_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"deque_construction_fixtures.txt",fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} distinct roots, {32*count} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.prior.jd.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models=set(report["models"])
    assert len(models)==len(report["models"])==count and models=={int(v) for v in report["descriptor"]["roots"]}
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in models for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186h-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_construction_evidence.json").read_bytes()==evidence
        assert (out/"deque_construction_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_construction_families_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_construction_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    names=("CopyConstRange","CopyMutableRange","MoveRange","CopyThenMove","MoveThenCopy","TraitsConstruct","AllocatorConstruct","EventCopy","MemberCopy")
    return {v:dict(elf_va=f"{v:08x}",model="DequeConstructionModel::"+names[report["descriptor"]["roots"][str(v)]],native_compiled_cases="32",conditional_objects="[]",callbacks="[]") for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=4
    current,base,ledger,rank,old=rm.read(i);prior=set(ledger)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"latest"/"verified-delta.tsv",rm.PARENT_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    expected={v for row in rm.ROWS for v in row[:9]}-base-prior
    assert len(expected)==63
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.prior.jd.EXCLUDED
                new[v]=row
    assert set(new)==expected and len(new)==63
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==121 and len(ledger)==184 and len(union)==30431 and union<=defined and not base&set(ledger) and not rm.prior.jd.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==5888 and sum(int(r["native_compiled_cases"]) for r in new.values())==2016
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==185
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.prior.jd.CATALOG,parent_inventory_sha256=rm.prior.jd.INV_SHA,prior_delta_artifact=rm.PARENT,prior_delta_sha256=rm.PARENT_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),native_source_delta_artifact=rm.PARENT,full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=2016,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.prior.jd.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
