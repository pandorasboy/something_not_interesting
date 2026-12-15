#!/usr/bin/env python3
"""Independent frontier186j audit: rederive every exact cache closure,
replay and compare every case, compile independent models and preserve ledger."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import cache_frontier_families as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,3,16849248073,"30c373625235ac342f9dd6bac4bbfcdbcf795e14ae542f7443175a4b717357dc","f61eb428562aa86f08ed76aaacf1da529d91e11d13adb423799dc3a256ce067b","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (1,3,16850161694,"942216cad3bdee9ffe3ddcb38aec6bc2ac6f385e426d699cf719fec56caa6ca7","e278803aa431c2e7c4873a9540dd39a7699c6aae275fe340d9422d1379c361c3","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (2,3,16848578768,"ea6ee0c1a185be3c207d1fb98ba846c9feac430d889ca25e97606b41757d9cce","8497abd0be5bf1413e56ffe16d047c477828bc49c51021136e9aaea5d0f0babc","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (3,3,16850166508,"7e60f692fe2960e14a492e93634c0d90f00da2bab70448ffa0173c9f7cf45d2c","830ea1b95901da5975495e2982c4990f21c6b763a4daa78ab61b7a97368a780a","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (4,3,16848538813,"cf0251c7c983340d15d98e9c020cd81b4192936bb8b3df75194633b734220455","ae5a768d0f56c11643ca430455e6adf8e71ed91238dcc1ee0171998184269125","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (5,3,16849362907,"26a1dce683d1e45a923d7f3206da7642575c4f229d5071c7a856244887d4b69a","5e34f1549aa08ab42ec92c2ef93cc637fc6fdd81fd0aecce53982665898a5313","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (6,3,16850007256,"301cdaddea1872789bde1424802309b8533eb6f81d26f81ee3a3982bac6d3165","ca7efe84c3d370631503ba822bc18b6549088a1a6128058b82d51f207044a462","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (7,3,16849397972,"067a005b873b9a1ba0852542d32867d9c5b03cd1f1e8c693fd5c85ac4336fc0c","ae8912586db171ff0e631771991088dd82b84af752d5105f56de045ee2111db0","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (8,3,16849623478,"0e60ead263353cc50a381f0a514be1fd3e3e2b72261d7749925b2421ec93dae3","88f38408acdc5f0b4571dd5c674ebb287e4db0a0eed08d9c30e3f89bfe81da6a","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (9,3,16849467757,"bb3e8f0e5a4d0d86a2d8663b7317ddd910ac07642fe0a4ffe7910e3c725d2ceb","309b5ea6c0273ae0b29b5c13908c35a304e082ef41c0f45cc538c1f1993d04d3","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (10,3,16850131222,"30879526c9403faefaee30372b97194449241e893450373feff049c2f460c632","a3660d9249b31ee84b8be033f8d57deec543ff4c25791f76614812523fa99e7e","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (11,3,16850097081,"b74ec7653737e293850d9b905fc8eff97371783075cd0085352d03e66e07dee3","331a797173531ae0c89bd00d5b3b44b8a93a760e1d520fcd83d81aed4908c6e4","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (12,3,16849083493,"f16e2ef4ca0059ba0d298a4913d5632dcefc602dcb3bc187b2f25972e9378ed5","2b3c41ec050bb66b3c9703842e50cbaad11c97781abf2cfcae3ba14a943d8242","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (13,3,16849673360,"0713cf41b7205e5f2b8f73bfd2a81d64039db0b1cd6ea5d228aaefd12bb6ccf6","eae6c7d9d02ce166c71eebc47e94a629b491ddae0dbaf04314e47c42cdb57222","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (14,3,16849402979,"ada5efa8fbfdc6d81411a720e8b0757eec8d4787b643f9a72303d4fda7515637","e2729044692168262d297229778cc322ee337fcc19d62685a8cd58e295ff9e83","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (15,3,16848633603,"5a795d6b833ce1c494489e9ee454fa50547d49150526637ca28b53f234adb925","bb7f439424170d6bd2825f6085ddd80f44ab3003a4b1f0f024a07e58ec03f942","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (16,3,16849087640,"a24f2248a3f46a7301a604c729909532e17cdbb6892a0703237757a98cea3876","3e0217037615b408c0b55f09a3da59cd5a53c4b46ce00833393bb1a00a532649","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
 (17,3,16849198400,"c409542eecccd4b135c13060f87423a84a6d70845e2b16ac9db526d2ac84a89f","06d19beee7b58dff439d3da124c6a22b342a610a0c401d3c444df244def71cf9","e78972b7e20ae68ee502c35f792918f7b73f39da00ff0803d516fa6171ce39ed"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"cache_frontier_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"cache_frontier_fixtures.txt",fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} roots, {32*count} native/C++ comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.jd.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models=set(report["models"])
    assert len(models)==len(report["models"])==count and models=={int(v) for v in report["descriptor"]["roots"]}
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in models for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186j-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"cache_frontier_evidence.json").read_bytes()==evidence
        assert (out/"cache_frontier_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"cache_frontier_families_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"cache_frontier_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    names=("Construct","ClearEntries","IsInvalid","ScopedCSConstruct","ClockTime","ClockFrequency")
    return {v:dict(elf_va=f"{v:08x}",model="CacheFrontierModel::"+names[report["descriptor"]["roots"][str(v)]],native_compiled_cases="32",conditional_objects="[]",callbacks=json.dumps([rm.IMPORTS[i] for i in ((0,1,2),(3,4,5,6),(5,6),(3,),(5,6),(6,))[rm.ROOTS[v]]])) for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=4
    current,base,ledger,rank,old=rm.read(i);prior=set(ledger)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"frontieri"/"verified-delta.tsv",rm.PARENT_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    expected=set(rm.ROOTS)-base-prior
    assert len(expected)==54
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.jd.EXCLUDED
                new[v]=row
    assert set(new)==expected and len(new)==54
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==247 and len(ledger)==301 and len(union)==30548 and union<=defined and not base&set(ledger) and not rm.jd.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==9632 and sum(int(r["native_compiled_cases"]) for r in new.values())==1728
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==302
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.jd.CATALOG,parent_inventory_sha256=rm.jd.INV_SHA,prior_delta_artifact=rm.PARENT,prior_delta_sha256=rm.PARENT_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),native_source_delta_artifact=rm.PARENT,full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=1728,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.jd.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
