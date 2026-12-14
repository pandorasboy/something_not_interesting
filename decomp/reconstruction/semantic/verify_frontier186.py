#!/usr/bin/env python3
"""First catalog186 incremental ledger. Re-derive original bodies, replay
every bounded fixture, freshly compile independent C++, and require exact
source evidence and strict disjointness from catalog186."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import cache_key_equality as rm
from verify_frontier185b import FIELDS,canonical
from ordered_tree_single_erase import pinned
SOURCE=16803860963
EH="75700db364b87f6124f6e70e31288df5d15c2f23f8c79e09de8a8172996f7633"
FH="ed2d1c5ef0ceb7d0fa6a0b3f87a96154ddb49d7d8e4f8f14a7e1d4a0e179eee5"
VH="15df02e8e49c145954d83c6fa38d15dd6cac12f60fdf8fba2baa4157fe6e76ac"
EXCLUDED={0x1777564,0x177758c}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,rank=rm.read(i);data=(i/"libgrowtopia.so").read_bytes()
    assert rm.sha(data)==rm.mc.lift.SHA
    image,bodies,raws,stubs=rm.derive(data,current,rank)
    assert rm.CONST_INDEX in bodies and not {rm.INDEX,rm.LEAK,rm.IS_LEAKED,rm.HARD}&bodies.keys()
    src=i/"source"
    report=json.loads(pinned(src/"cache_key_equality_evidence.json",EH))
    fixture=pinned(src/"cache_key_equality_fixtures.txt",FH)
    verdict=pinned(src/"compiled-native-result.txt",VH)
    assert verdict==b"models=19 comparisons=608\n"
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.CATALOG
    assert report["inspection_artifact"]==16749673188 and report["coverage_credit"]==0 and report["native_cases"]==608 and not report["rejected"]
    assert report["excluded_other_group_roots"]==[0x14c77f4,0x1544f58]
    assert canonical([bodies[v] for v in sorted(bodies)])==report["bodies"]
    models={m["va"]:m for m in report["models"]}
    assert len(models)==len(report["models"])==19 and set(models)==rm.ROOTS
    lines=["gt403-cache-key-equality-v1"];ledger={}
    for v in sorted(rm.ROOTS):
        assert v in defined and v not in base and v not in EXCLUDED and v not in ledger
        cases=[]
        for seed in range(rm.CASES):
            vals,e=rm.fixture(image,bodies,raws,stubs,v,seed)
            assert e["seed"]==seed and e["inputs"][0]==v and vals==e["inputs"]+e["result"]
            cases.append(e);lines.append(" ".join(f"{n:x}" for n in vals))
        m=dict(va=v,model=rm.metadata(v)["model"],descriptor=bodies[v],native_cases=rm.CASES,case_evidence=cases)
        assert canonical(m)==models[v]
        ledger[v]=rm.metadata(v)
    assert fixture==("\n".join(lines)+"\n").encode()
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186-") as tmp:
        exe=pathlib.Path(tmp)/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"cache_key_equality_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(src/"cache_key_equality_fixtures.txt")])==verdict
    union=base|ledger.keys();assert len(base)==30247 and len(defined)==48120 and len(ledger)==19 and len(union)==30266 and union<=defined and not base&ledger.keys() and not EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==608
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.CATALOG,parent_inventory_sha256=rm.INVENTORY_SHA,source_evidence_artifact=SOURCE,source_evidence_sha256=EH,source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base),new_roots_this_run=len(ledger),new_native_compiled_cases_this_run=comparisons,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len(base-union),duplicate_roots=len(base&ledger.keys()),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
