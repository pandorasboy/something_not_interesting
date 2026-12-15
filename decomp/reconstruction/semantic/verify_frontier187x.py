#!/usr/bin/env python3
"""Independent audit of actual HttpStreamEntity and HttpEntity destruction."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,collections
import http_stream_destroy as mt
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16869184315
EXPECTED={0x16ab474,0x141fa7c}
def replay(i):
    name="http_stream_destroy"
    evidence=pinned(i/name/"http_stream_destroy_evidence.json","4a7381dd3ff02cf80fc7fd771197ec21266fa412163f10b9bacc7e5581b84600")
    fixtures=pinned(i/name/"http_stream_destroy_fixtures.txt","c9264018dda6969f3058bdd379021f046088dc85cd1e8fb2e70f2b89955d5a3d")
    verdict=pinned(i/name/"compiled-native-result.txt","72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf")
    assert verdict==b"2 distinct roots, 64 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==mt.mc.lift.SHA and report["source_catalog_artifact"]==mt.baseline.CATALOG and report["source_delta_artifact"]==mt.PARENT and report["source_inspection_artifact"]==mt.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(mt.ROOTS)
    d=report["descriptor"]
    q=d["vptrs"][str(mt.ENTITY)]
    assert q["point"]==31108904 and q["rtti_relocation"]["symbol"]=="_ZTIN11ubiservices10HttpEntityE"
    assert q["abstract_destructor_slots"]==[dict(slot=q["point"],zero=True),dict(slot=q["point"]+8,zero=True)]
    assert d["paths"]==[["_ZTIN11ubiservices16HttpStreamEntityE","_ZTIN11ubiservices10HttpEntityE"],["_ZTIN11ubiservices10HttpEntityE","_ZTIN11ubiservices16RefCountedObjectE"]]
    cases=report["cases"];assert len(cases)==64 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    assert sum(len(c["elements"]) for c in cases)==306
    assert collections.Counter(e[0] for c in cases for e in c["events"])=={1:52,3:32}
    assert sum(len(c["vptr_events"]) for c in cases)==160
    assert collections.Counter(len(c["events"]) for c in cases if c["va"]==mt.ROOT)=={2:18,3:8,4:6}
    assert sum(not c["elements"] for c in cases if c["va"]==mt.ROOT)==6
    for c in cases:
        stream=c["va"]==mt.ROOT
        assert c["entries"]==([[mt.ROOT,mt.OUTER],[mt.QUEUE,mt.OBJ],[mt.FULL,mt.OBJ]] if stream else [])+[[mt.ENTITY,mt.OUTER],[mt.REF,mt.OUTER]]
        assert [x[0] for x in c["vptr_events"]]==([mt.ROOT+32] if stream else [])+[mt.ENTITY+28,mt.REF+28]
        assert c["writes"]==list(range(mt.OUTER,mt.OUTER+8))
        assert not c["smart"] and not c["dec"]
        assert not set(c["trace"])&set(d["dead"])
        if stream:
            assert c["events"][-1]==[3,mt.SP-0x30-0x20-0x70-0x28,mt.MAP,8]
            assert all(e[0]==1 and e[1]==mt.OBJ and e[2] in mt.BLOCKS and e[3]==32 for e in c["events"][:-1])
            assert c["trace"].count(mt.FULL)==1
        else:assert not c["events"] and not c["elements"] and not c["reads"] and mt.FULL not in c["trace"]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187x-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        mt.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"http_stream_destroy_evidence.json").read_bytes()==evidence
        assert (out/"http_stream_destroy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"http_stream_destroy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"http_stream_destroy_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=mt.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert mt.sha(data)==mt.mc.lift.SHA
    _,symbols=mt.mc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==2 and roots<=defined-base-set(prior) and not roots&mt.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        domain=["actual_non_deleting_primary_and_abstract_base_destruction","exact_vtable_GOT_and_zero_offset_RTTI_path","abstract_HttpEntity_zero_destructor_slots_no_virtual_dispatch","no_unwind_or_concurrency"]
        callbacks=[]
        if v==mt.ROOT:
            domain+=["initialized_eight_slot_map_one_to_three_live_nodes","actual_Queue_deque_trivial_element_and_base_destroy","no_actual_heap_free"]
            callbacks=["synthetic_typed_node_and_map_deallocate"]
        model="HttpStreamDestroyModel::Destroy" if v==mt.ROOT else "HttpStreamDestroyModel::DestroyBase"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==216 and len(union)==30764 and union<=defined and not base&set(ledger) and not mt.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==6912
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==217
    summary=dict(elf_sha256=mt.mc.lift.SHA,parent_catalog_artifact=mt.baseline.CATALOG,parent_inventory_sha256=mt.baseline.INV_SHA,source_delta_artifact=mt.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30762,new_roots_this_run=len(new),new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(mt.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=mt.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
