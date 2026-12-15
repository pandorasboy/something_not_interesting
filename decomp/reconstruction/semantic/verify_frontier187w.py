#!/usr/bin/env python3
"""Independent audit of actual String::InternalContent COW destruction."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,collections
import internal_content as mt
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16870205678
EXPECTED={0x16ac7bc}
def replay(i):
    name="internal_content"
    evidence=pinned(i/name/"internal_content_evidence.json","a0bd2a6aed1d4cbb72fae15007a34e3e7ee6113b6c73948f25fb57c07d972834")
    fixtures=pinned(i/name/"internal_content_fixtures.txt","fbb2a6f1b64be87434c10c31534b350e22f4a7dd8c30b5048a15432161059e08")
    verdict=pinned(i/name/"compiled-native-result.txt","f89551d97da2c92f1c06cb5a6d0081ec9fbbec5a81cd67f37aa406ee9c28ada7")
    assert verdict==b"1 distinct root, 32 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==mt.mc.lift.SHA and report["source_catalog_artifact"]==mt.baseline.CATALOG and report["source_delta_artifact"]==mt.PARENT and report["source_inspection_artifact"]==mt.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(mt.ROOTS)
    cases=report["cases"];assert len(cases)==32 and {(c["va"],c["seed"]) for c in cases}=={(mt.INTERNAL,s) for s in range(32)}
    assert collections.Counter((c["empty"],c["selector"]) for c in cases)=={(True,0):4,(True,1):4,(False,0):12,(False,1):12}
    for c in cases:
        assert c["events"][:7]==[mt.INTERNAL,mt.BASIC,mt.cc.DTOR,0x155e70c,0x155e72c,mt.cc.DISPOSE,mt.cc.EMPTY]
        assert c["events"][7:]==([mt.REF] if c["empty"] else [mt.cc.EXCHANGE,mt.cc.SELECTOR,0x14066a8 if c["selector"] else 0x1406704,mt.REF])
        assert c["vptr_stores"]==[mt.INTERNAL+32,mt.REF+28]
        assert c["trace"].count(mt.cc.DISPOSE)==1 and c["trace"].count(mt.cc.EXCHANGE)==int(not c["empty"])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187w-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        mt.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"internal_content_evidence.json").read_bytes()==evidence
        assert (out/"internal_content_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"internal_content_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"internal_content_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=mt.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert mt.rb.digest(data)==mt.mc.lift.SHA
    _,symbols=mt.mc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==1 and roots<=defined-base-set(prior) and not roots&mt.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        domain=["actual_non_deleting_InternalContent_BasicString_and_custom_COW_destruction","exact_empty_sentinel_or_positive_surviving_COW_count","synthetic_pthread_presence_selector_never_invoked","original_plain_and_exclusive_access_decrement","exact_primary_and_base_vptr_stores","no_terminal_disposal_allocation_unwind_or_concurrency"]
        model="InternalContentOwnershipModel::DestroyNonterminal"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(["synthetic_pthread_presence_selector_never_invoked"]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==214 and len(union)==30762 and union<=defined and not base&set(ledger) and not mt.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==6848
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==215
    summary=dict(elf_sha256=mt.mc.lift.SHA,parent_catalog_artifact=mt.baseline.CATALOG,parent_inventory_sha256=mt.baseline.INV_SHA,source_delta_artifact=mt.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30761,new_roots_this_run=len(new),new_native_compiled_cases_this_run=32,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(mt.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=mt.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
