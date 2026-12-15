#!/usr/bin/env python3
"""Independent incremental audit of five forwarding copy constructors."""
import argparse,json,os,pathlib,subprocess,tempfile,time
import forwarding_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16870464615
EXPECTED={0x15113fc,0x149dbd4,0x14a5c4c,0x14a8278,0x14a8c0c}
def replay(i):
    path=i/"forwarding_copy"
    evidence=pinned(path/"forwarding_copy_evidence.json","9d6cfb9c450a86ee80eac4e04bddd241b497363824c0bdf8cb38c75758895db0")
    fixtures=pinned(path/"forwarding_copy_fixtures.txt","d2b32307bc1e1771cb446441d5fc5e6bc1a29c3e8ffc73a409a990f6b505ae00")
    verdict=pinned(path/"compiled-native-result.txt","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512")
    assert verdict==b"5 distinct roots, 160 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert not report["rejected"] and {r["va"] for r in report["models"]}==EXPECTED==set(fc.ROOTS) and len(report["models"])==5 and all(r["native_cases"]==32 for r in report["models"])
    assert len(report["bodies"])==37 and len({b["va"] for b in report["bodies"]})==37
    cases=report["cases"];assert len(cases)==160 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    points={int(v):p for v,p in report["points"].items()}
    assert points[fc.BATCH]["point"]==31112088 and points[fc.INNER]["point"]==31112120
    assert points[fc.EVENT]["point"]==31085096 and points[fc.REF]["point"]==31112984
    assert len(report["paths"])==6 and all(len(p)==2 for p in report["paths"])
    assert sum(len(c["stores"]) for c in cases)==448
    assert sum(c["trace"].count(fc.CAS) for c in cases)==160
    assert sum(c["trace"].count(0x1443348) for c in cases)==256
    assert sum(c["trace"].count(0x1591720) for c in cases)==128
    for c in cases:
        v,s=c["va"],c["seed"];batch=v==fc.BATCH
        chain=[fc.ABASE,fc.INNER,fc.BATCH] if batch else [fc.REF,fc.EVENT]+([v] if v!=fc.EVENT else [])
        assert c["stores"]==[a+points[a]["store"] for a in chain]
        assert c["trace"].count(fc.CAS)==(s//2&1)+((s//2>>1)&1)
        assert not set(c["trace"])&set(report["dead"])
        bias=0x40000000+((s&1)<<32)
        assert c["inputs"][:4]==[v,s,bias+points[fc.INNER if batch else fc.EVENTS[0] if v==fc.EVENT else v]["point"],bias+points[v]["point"]]
        assert c["trace"].count(0x1591720)==c["trace"].count(0x15e174c)==(0 if batch else 1)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187y-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        fc.generate(i,out)
        assert (out/"forwarding_copy_evidence.json").read_bytes()==evidence
        assert (out/"forwarding_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"forwarding_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"forwarding_copy_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    roots=replay(i)
    assert roots<=defined-base-set(prior) and not roots&fc.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        domain=["actual_original_forwarding_copy","exact_primary_vptr_GOT_RTTI","distinct_source_destination","null_or_distinct_positive_uncontended_controls","no_heap_unwind_concurrency"]
        if v==fc.BATCH:
            model="ForwardingCopyModel::CopyAsyncResultBatch";domain+=["source_inner_vptr_destination_outer_vptr","actual_AsyncResultBase_and_inner_copy"]
        else:
            model="ForwardingCopyModel::CopyEventInfoBase" if v==fc.EVENT else "ForwardingCopyModel::CopyEventInfoDerived"
            domain+=["actual_RefCountedObject_copy_reset_count","actual_two_String_SmartPtr_copies","scalar_offsets_16_24_28_40_44","actual_empty_null_storage_vector_copy"]
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==221 and len(union)==30769 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==7072
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==222
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30764,new_roots_this_run=len(new),new_native_compiled_cases_this_run=160,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
