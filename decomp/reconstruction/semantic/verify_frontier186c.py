#!/usr/bin/env python3
"""Independent catalog186c audit. Re-execute both exact original closures
and independently compile C++; match all evidence and historical rows."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import identifier_ordering as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,7,16844831553,"086c2a552e6874002d4827276483261c34a8bbc82971a409f2b7c4b992b86190","41aa0cf9dbe5cb940eb1c4ed2173da65a532240a11688f42920e902454d65b7f","0e8ef5e3dfb404e80ec6ee4ee209843eefcb36a818ec4c556c0518a81fc94453"),
 (1,8,16844027542,"09ca844ed2e9edd1cb47c8b700aac6f81456ee875130bd31a26f854c19387aac","c710d4cbf6decfed9285b53f9cd488506da0053ede37c2e2d8558d2467059bbf","babb98db1abd5f35f03b0dba27d00c66b58702d4c89e94f66e11f92803eec3f9"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"identifier_ordering_evidence.json",eh)
    report=json.loads(evidence)
    fixture=pinned(p/"identifier_ordering_fixtures.txt",fh)
    verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"models={count} comparisons={32*count}\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG and report["source_delta_artifact"]==rm.DELTA
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit"]==0 and report["lane"]==lane
    assert report["native_cases"]==count*32 and not report["rejected"]
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==count and set(models)==rm.ROOTS[lane]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186c-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        # Generate does not consume any source lane report or fixture.
        # It re-derives exact ELF bodies and executes every original fixture.
        rm.generate(i,out,lane)
        assert (out/"identifier_ordering_evidence.json").read_bytes()==evidence
        assert (out/"identifier_ordering_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"identifier_ordering_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"identifier_ordering_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    return {v:rm.metadata(v,lane) for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=2)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=2
    current,defined,base,ledger,rank=rm.read(i);prior=set(ledger)
    old_bytes=pinned(i/"delta"/"verified-delta.tsv",rm.LEDGER_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.EXCLUDED
                new[v]=row
    assert set(new)==set.union(*rm.ROOTS) and len(new)==15
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==40 and len(ledger)==55 and len(union)==30302 and union<=defined and not base&set(ledger) and not rm.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==1760 and sum(int(r["native_compiled_cases"]) for r in new.values())==480
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==56
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INVENTORY_SHA,prior_delta_artifact=rm.DELTA,prior_delta_sha256=rm.LEDGER_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=480,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
