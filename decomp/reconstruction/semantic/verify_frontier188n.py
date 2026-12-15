#!/usr/bin/env python3
"""Independent Frontier188n separate-member typed pair replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import id_separate_pair as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16891783112
EVIDENCE_SHA="245bece47967bf50238623fac0352ea7b9aab0e37eba6816d0dbeeecbe544c3f"
FIXTURES_SHA="c0d228e1cec997de146a0fb05f5c7cba96777f27b7deb11fdfe37e18ac17073f"
VERDICT_SHA="b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"pairs"
    evidence=pinned(folder/"id_separate_pair_evidence.json",EVIDENCE_SHA);fixtures=pinned(folder/"id_separate_pair_fixtures.txt",FIXTURES_SHA);verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"7 distinct roots, 224 native/compiled comparisons passed\n"
    report=json.loads(evidence);roots={r["va"] for r in report["models"]}
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION and report["historical_parents"]==[fc.h.PARENT,fc.uinfo.PARENT]
    assert roots==fc.ROOTS and len(report["models"])==7 and roots<=defined-base-set(prior) and roots<=set(symbols) and not roots&fc.baseline.EXCLUDED and not report["rejected"] and not report["closure_only"]
    assert all(r["native_cases"]==32 and r["name"]==current[r["va"]]["name"] for r in report["models"])
    bodies={r["va"]:r for r in report["bodies"]};assert len(bodies)==len(report["bodies"])==105 and roots<=set(bodies) and set(bodies)-roots<=base|set(prior)
    assert len(report["cases"])==224 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert all(tuple(e["target_va"] for e in bodies[v]["edges"])==fc.SPECS[v] for v in roots)
    assert all({e["offset"] for e in m["inactive_edges"]}=={64,72} for m in report["models"])
    assert all(sum(c["trace"].count(v) for c in report["cases"])==n for v,n in ((fc.STRING,256),(fc.CAS,128)))
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];mode=seed//2;obj=fc.sd.gs.OBJ
        assert c["args"]==[obj,fc.SRC,fc.SRC2] and c["trace"][0]==v and c["trace"].count(v)==1
        assert not set(c["trace"])&set(report["dead"])
        assert [pc for pc in c["trace"] if pc in roots]==[v]
        fields=[(fc.SRC,8,8)]
        if v==fc.USER:fields.append((fc.SRC2,16,32))
        rd=set();wr=set()
        for addr,so,do in fields:
            rd|=fc.sd.span(addr+so,8)|fc.sd.span(obj+do,8);wr|=fc.sd.span(obj+do,8)
        count=sum(bool(mode&(1<<k)) for k in range(len(fields)))
        assert c["trace"].count(fc.STRING)==len(fields) and c["trace"].count(fc.CAS)==count
        if count:rd|=fc.sd.span(fc.CTRL+8,4);wr|=fc.sd.span(fc.CTRL+8,4)
        if v in fc.TREES:
            so=fc.TREES[v];do=so+16
            rd|=fc.sd.span(fc.SRC2+so+16,8);wr|=fc.sd.span(obj+do+8,4)|fc.sd.span(obj+do+16,32)
        else:
            so=24 if v==fc.USER else 0;do=so+16
            rd|=fc.sd.span(fc.SRC2+so,16)|fc.sd.span(obj+do,8);wr|=fc.sd.span(obj+do,24)
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert len(c["inputs"])==6+3*fc.SIZE+32 and len(c["result"])==3*fc.SIZE+32
        assert c["inputs"][:6]==[v,seed,obj,fc.SRC,fc.SRC2,fc.CTRL]
        assert c["inputs"][6+fc.SIZE:6+3*fc.SIZE]==c["result"][fc.SIZE:3*fc.SIZE]
    recon=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188n-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(recon/"semantic"/"id_separate_pair.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"id_separate_pair_evidence.json").read_bytes()==evidence and (out/"id_separate_pair_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/"id_separate_pair_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"id_separate_pair_fixtures.txt")])==verdict
    for v in sorted(roots):
        domain=["actual_original_typed_pair_from_separate_member_references","distinct_initialized_source_and_destination","actual_String_retain_null_or_positive_nonoverflowing_count","exact_member_order_memory_and_padding","no_nonempty_copy_allocation_unwind_disposal_or_concurrency"]
        domain.append("empty_self_linked_tree_header" if v in fc.TREES else "null_storage_empty_vector")
        if v==fc.USER:domain.append("shared_nullable_String_controls_with_independent_member_references")
        ledger[v]=dict(elf_va=f"{v:08x}",model="IdSeparatePairModel::Construct",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==150 and len(union)==31005 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==4800
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==151
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30998,new_roots_this_run=7,new_native_compiled_cases_this_run=224,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
