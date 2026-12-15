#!/usr/bin/env python3
"""Independent FlumeLog deque actual destruction closure replay."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import flume_deque as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16857866162
EVIDENCE="8b1263e5d49eabf930f3f7737bc6fd998c5e01502f69ac2c8bc4709e9e5f3788"
FIXTURES="af647fa0803f2c811fc139294658bbb3c26b34ff50d290d1c5a412dd362aa2a8"
VERDICT="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
ROOTS=set(rm.ROOTS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"flume_deque_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"flume_deque_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"]
    assert ROOTS=={0x15675f8,0x15be00c,0x151b170,0x160f41c}==set(report["models"])==set(report["descriptor"]["roots"])
    assert ROOTS<=defined-base-set(prior)
    assert len(report["models"])==4 and len(report["cases"])==128
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in ROOTS for s in range(32)}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.bs.digest(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187f-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"flume_deque_evidence.json").read_bytes()==evidence
        assert (out/"flume_deque_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"flume_deque_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"flume_deque_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v in defined and v not in base and v not in prior and v not in rm.baseline.EXCLUDED
        objects=["initialized_valid_three_node_deque_96_byte_elements","original_FlumeLog_String_JsonWriter_Json_and_nonterminal_SmartPtr_destruction","original_array_header_count_loop_reference_clear_and_typed_release_arguments","ordered_original_range_traversal_and_exact_memory_effects","normal_return_no_real_heap_release_terminal_refcount_or_unwind"]
        callbacks=["synthetic_defined_EalMemFree:_Z10EalMemFreePv"]
        if v==rm.FULL:
            objects+=["original_deque_base_node_and_map_cleanup"]
            callbacks+=["synthetic_typed_allocator_node_and_map_deallocate"]
        new[v]=dict(elf_va=f"{v:08x}",model="FlumeDequeModel::"+{rm.WRAPPER:"DestroyData",rm.AUX:"DestroyDataAux",rm.FULL:"DestroyDeque",rm.RANGE:"DestroyRange"}[v],native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==85 and len(union)==30633 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2720
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==86
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30629,new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
