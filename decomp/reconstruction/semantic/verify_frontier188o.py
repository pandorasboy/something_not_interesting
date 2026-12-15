#!/usr/bin/env python3
"""Independent Frontier188o zero-argument dispatch replay and disjoint cumulative ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import boost_zero_dispatch as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16894660196
EVIDENCE_SHA="8b9fe5318552097d58cfbf2a944be89f3cedbb8ad6c31f3f44bfcad83627a989"
FIXTURES_SHA="e888885e17d6978b53dbbeb5a36d3b680c3b8ff0ff504892acfc703a50d62f4c"
VERDICT_SHA="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"boost_zero_dispatch_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"boost_zero_dispatch_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"6 distinct roots, 192 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT and not report["rejected"]
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==6 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==192 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    virtual={v for v,d in desc.items() if d["virtual"]}
    assert virtual==set(report["virtual_supported_roots"])=={0xa1d2dc,0xa1d4c0,0xb22248}
    assert sum(c["virtual"] for c in report["cases"])==48 and len({c["target"] for c in report["cases"]})==9
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];virt=c["virtual"];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert d["root"]["body_sha256"]==fc.GROUP and d["root"]["name"]==current[v]["name"]
        assert x[:2]==[v,seed] and len(x)==13 and len(y)==6 and virt==bool(x[7]&1)
        assert virt==bool(d["virtual"] and seed//2>=8)
        allowed={q["target"]["va"] for q in d["virtual"]} if virt else {t["va"] for t in d["direct"]}
        assert c["target"] in allowed
        adjustment=x[7] if x[7]<(1<<63) else x[7]-(1<<64)
        assert y==[x[8]+(adjustment>>1),bias+c["target"],x[12],int(virt),40 if virt else 24,0]
        assert c["trace"]==[v,v+4,v+8,v+12]+([v+16,v+20] if virt else [])+[v+24]
        reads=fc.span(x[2],24)|(fc.span(y[0],8)|fc.span(x[10],8) if virt else set())
        assert c["reads"]==sorted(reads) and not c["writes"]
        if virt:
            assert any(q["point"]+bias==x[9] and q["slot"]+bias==x[10] and q["offset"]==x[6] and q["target"]["va"]==c["target"] for q in d["virtual"])
            assert x[11]==y[1]
        else:assert x[6]==y[1] and x[9:12]==[0,0,0]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188o-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"boost_zero_dispatch.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"boost_zero_dispatch_evidence.json").read_bytes()==evidence
        assert (out/"boost_zero_dispatch_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"boost_zero_dispatch_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"boost_zero_dispatch_fixtures.txt")])==verdict
    assert desc[0xa52c98]["rtti_path"]==["_ZTI18SurfaceAnzuChannel","_ZTI7Surface"] and not desc[0xa52c98]["virtual"]
    assert all(d["rtti_path"] is None for v,d in desc.items() if v!=0xa52c98)
    assert all(d["ignored_invoker_argument"]==(v==0xa1d4c0) for v,d in desc.items())
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_typed_zero_argument_member_pointer_tail_dispatch","initialized_synthetic_member_pointer_and_receiver_regions","signed_this_adjustment","exact_defined_method_identity_selected_zero_argument_entries","no_callback_execution_lifetime_unwind_or_concurrency"]
        domain.append("exact_relocation_backed_primary_virtual_slots" if v in virtual else "direct_dispatch_only_no_proven_virtual_slot")
        if d["rtti_path"]:domain.append("unique_zero_offset_RTTI_inheritance_path")
        callbacks=sorted({"synthetic_nonmutating_tail_return:"+t["matched_aliases"][0] for t in d["direct"]}|{"synthetic_primary_virtual_tail_return:"+q["target"]["matched_aliases"][0] for q in d["virtual"]})
        ledger[v]=dict(elf_va=f"{v:08x}",model="BoostZeroDispatchModel::Invoke",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==156 and len(union)==31011 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==4992
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==157
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31005,new_roots_this_run=6,new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
