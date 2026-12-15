#!/usr/bin/env python3
"""Independent frontier186g audit: rederive every exact deque closure,
replay and compare every case, compile independent models and preserve ledger."""
import argparse,concurrent.futures,csv,json,os,pathlib,subprocess,tempfile,time
import deque_ownership_families as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
PINS=(
 (0,1,16846853408,"ecb9147a7f6ef34656e94f7a5543b4456b1c3fa142c3bad89afbb635311bd59b","f9c4bdabb7abf3145d985f7d09803a9ee249c08e17b32e409271a0d1755daf7e","3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"),
 (1,1,16846313845,"397f1d36bc9949d6136f25c664c507f88e2525f29e9acb824e04c849086b9cfd","71ab31d02692dbf7a32b4726e69aa3261ab30420f4c515d8da141d8e1d26e755","3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"),
 (2,3,16846682178,"6130d7617ae3069648f33e45506c22ee6b533347268400a8c755e6b334897eba","2cd11569dd8cdae21f7609f4e677fb02f75823c46d043cfc1cbf48be951788ea","7769640f084cdaf3553cf476bf96651295b06e7d08068013b1ef6d298615d70a"),
 (3,5,16846418681,"cbd7f00bc3f7fa806fc4a7d79e9a33d933415cb6f9ac3ba120e846b0a607778d","9556f2c8ad97cca925be8fac11cbbda346e8bbf87df36be202bd0b632b0295e6","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (4,5,16846766779,"856712690ce77ec35aae4133fd194d93b7cb7b50dd36a104bd11d1e5c2d82c2d","a8dd989e8fcf3c9146ccd5d407af7fac6c774beda6e1423ff4988b887b2af9ed","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (5,5,16845698164,"80ac7ee45c78d1d2b57caba15a4ea27c130e9993b1275c7744a94d3ffa747f0d","dafab184deae3aa5191cefe407fa64eac1f6dabdf78968546abf1e165d509105","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (6,5,16847705538,"ae55ca03a28afcb60fc7b9508325dd04f28773616204ff98a998a60d28f4b8d7","f5f4d73bb2119497f7d4ce359c3d08cdf3016c8b696b6ffee50dbccdf1c7a092","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (7,5,16846751857,"55956f7914d7c0b3d25a1d71168ac73e229fb98027b4041c9649eea704fa1cce","81bd8c9bd5a57eb669c863ec5509f4405f63ad95c519c881af034060c2ac0263","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (8,6,16847545907,"01fcc9e9959b6cc379f255d739c335d7010924208ca332c9385ea6adac3b0fa7","c6b5437cf86c7f9488f8274ba7895ab5483e685ba8a24a41434468b99902c3a1","8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"),
 (9,5,16847251332,"71192b5fe0b532d599d7e9aaeeb788ffe175b06ca47fe73fcba8bc3e276512b9","4f5b4ef4c91395c209db3527483cb3ff44fde32b4a01e5b95954d7f8d57ebc97","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 (10,6,16846332690,"226190d27bd4b6df924a2433bf84a79dbe846e92d177a53492ed9dee7d97fa0a","b977075750470d2f36fddd330edbb0b49f107a06033615d8fd488442d1e43414","8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"),
 (11,6,16846783944,"5bee2c50ad0cd67198d7dd4667c86fd3c13acf8a5afaf315ec2c865425dedd06","5af88fa96e7d1099d05ac1d4fd9088c8484e6fd76e3015f611a0494548b8d3d2","8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"),
)
def worker(job):
    i,pin=job;lane,count,artifact,eh,fh,vh=pin;start=time.monotonic()
    p=i/f"lane{lane}"
    evidence=pinned(p/"deque_ownership_evidence.json",eh);report=json.loads(evidence)
    fixture=pinned(p/"deque_ownership_fixtures.txt",fh);verdict=pinned(p/"compiled-native-result.txt",vh)
    assert verdict==f"{count} distinct roots, {32*count} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.jd.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and report["lane"]==lane
    assert len(report["cases"])==count*32 and not report["rejected"]
    models=set(report["models"])
    assert len(models)==len(report["models"])==count and models=={int(v) for v in report["descriptor"]["roots"]}
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in models for s in range(32)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier186g-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out,lane=lane))
        assert (out/"deque_ownership_evidence.json").read_bytes()==evidence
        assert (out/"deque_ownership_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"deque_ownership_families_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"deque_ownership_fixtures.txt"),str(lane)])==verdict
    print(f"lane{lane}: {count} roots / {32*count} comparisons in {time.monotonic()-start:.2f}s",flush=True)
    names=("DestroyRange","DestroyRangeAux","DestroyDeque","EraseAtEnd","Clear","DestroyMember")
    return {v:dict(elf_va=f"{v:08x}",model="DequeOwnershipModel::"+names[report["descriptor"]["roots"][str(v)]],native_compiled_cases="32",conditional_objects="[]",callbacks="[]") for v in sorted(models)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();start=time.monotonic();i=a.inputs;assert 1<=a.workers<=4
    current,base,ledger,rank,old=rm.read(i);prior=set(ledger)
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    old_bytes=pinned(i/"parent"/"verified-delta.tsv",rm.PARENT_SHA)
    old_rows=list(csv.DictReader(old_bytes.decode().splitlines(),delimiter="\t"))
    data=(i/"libgrowtopia.so").read_bytes();assert rm.sha(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    expected=({v for row in rm.ROWS for v in row[:5] if v}|rm.MEMBERS)-base-prior
    assert len(expected)==53
    new={}
    with concurrent.futures.ProcessPoolExecutor(max_workers=a.workers) as pool:
        for lane in pool.map(worker,[(i,p) for p in PINS]):
            for v,row in lane.items():
                assert v in symbols and v in defined and v not in base and v not in prior and v not in new and v not in rm.jd.EXCLUDED
                new[v]=row
    assert set(new)==expected and len(new)==53
    ledger.update(new);assert all(ledger[int(r["elf_va"],16)]==r for r in old_rows)
    union=base|set(ledger)
    assert len(base)==30247 and len(defined)==48120 and len(prior)==68 and len(ledger)==121 and len(union)==30368 and union<=defined and not base&set(ledger) and not rm.jd.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values())
    assert comparisons==3872 and sum(int(r["native_compiled_cases"]) for r in new.values())==1696
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    lines=(a.out/"verified-delta.tsv").read_bytes().splitlines()
    assert set(old_bytes.splitlines())<=set(lines) and len(lines)==122
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.jd.CATALOG,parent_inventory_sha256=rm.jd.INV_SHA,prior_delta_artifact=rm.PARENT,prior_delta_sha256=rm.PARENT_SHA,source_evidence_artifacts=[p[2] for p in PINS],source_commit=os.environ.get("GITHUB_SHA","local"),native_source_delta_artifact=rm.PARENT,full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base|prior),new_roots_this_run=len(new),new_native_compiled_cases_this_run=1696,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|prior)-union),duplicate_roots=len((base|prior)&set(new)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.jd.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.sha((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
