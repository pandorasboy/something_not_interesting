#!/usr/bin/env python3
"""Independent Frontier188g replay and exact disjoint ledger against Catalog188."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import boost_member_dispatch as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16887540035
EVIDENCE_SHA="950f2057db51f1a769d15be9519309045150826f51f41d281dc8e26193dbed2a"
FIXTURES_SHA="4caa7cbbf73b220589e4d7067d89093791cdaf5817834b7ec062de4c228daef6"
VERDICT_SHA="2de034190259a80c11804c4c2694dac6593825978eacd151006fbb4c8b680cbe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,rank=fc.read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"boost_member_dispatch_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"boost_member_dispatch_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"61 distinct roots, 1952 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and not report["rejected"]
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==61 and roots<=defined-base and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==1952 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    virtual={v for v,d in desc.items() if d["virtual"]}
    assert virtual==set(report["virtual_supported_roots"])=={0xaeab40,0xaf903c}
    assert sum(c["virtual"] for c in report["cases"])==32 and len({c["target"] for c in report["cases"]})==127
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];virt=c["virtual"];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert d["root"]["body_sha256"]==fc.GROUP and d["root"]["name"]==current[v]["name"]
        assert x[:2]==[v,seed] and len(x)==13 and len(y)==7 and virt==bool(x[7]&1)
        assert virt==bool(d["virtual"] and seed//2>=8)
        allowed={q["target"]["va"] for q in d["virtual"]} if virt else {t["va"] for t in d["direct"]}
        assert c["target"] in allowed
        adjustment=x[7] if x[7]<(1<<63) else x[7]-(1<<64)
        assert y==[x[8]+(adjustment>>1),x[5],bias+c["target"],x[12],int(virt),40 if virt else 24,0]
        assert c["trace"]==[v,v+4,v+8,v+12]+([v+16,v+20] if virt else [])+[v+24]
        reads=fc.span(x[2],24)|(fc.span(y[0],8)|fc.span(x[10],8) if virt else set())
        assert c["reads"]==sorted(reads) and not c["writes"]
        if virt:
            assert any(q["point"]+bias==x[9] and q["slot"]+bias==x[10] and q["offset"]==x[6] and q["target"]["va"]==c["target"] for q in d["virtual"])
            assert x[11]==y[2]
        else:assert x[6]==y[2] and x[9:12]==[0,0,0]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188g-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"boost_member_dispatch.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"boost_member_dispatch_evidence.json").read_bytes()==evidence
        assert (out/"boost_member_dispatch_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"boost_member_dispatch_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"boost_member_dispatch_fixtures.txt")])==verdict
    ledger={}
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_typed_member_pointer_tail_dispatch","initialized_synthetic_member_pointer_and_receiver_argument_regions","signed_this_adjustment","exact_defined_same_owner_method_identity","no_callback_execution_lifetime_unwind_or_concurrency"]
        domain.append("exact_relocation_backed_primary_virtual_slots" if v in virtual else "direct_dispatch_only_no_proven_virtual_slot")
        callbacks=sorted({"synthetic_nonmutating_tail_return:"+t["matched_aliases"][0] for t in d["direct"]}|{"synthetic_primary_virtual_tail_return:"+q["target"]["matched_aliases"][0] for q in d["virtual"]})
        ledger[v]=dict(elf_va=f"{v:08x}",model="BoostMemberDispatchModel::Invoke",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    union=base|roots;assert len(base)==30855 and len(defined)==48120 and len(ledger)==61 and len(union)==30916 and union<=defined and not base&roots and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==1952
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==62
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=len(base),new_roots_this_run=len(ledger),new_native_compiled_cases_this_run=cases,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len(base-union),duplicate_roots=len(base&roots),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
