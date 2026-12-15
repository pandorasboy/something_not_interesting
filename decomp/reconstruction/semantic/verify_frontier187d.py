#!/usr/bin/env python3
"""Independent member ownership replay and cumulative frontier187d ledger."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import member_ownership as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16856314235
EVIDENCE="304ef687b4765dff5929c0cfda11f43cb638ad1b3098e949153589d4c0e7d89f"
FIXTURES="5011247a8f6a298bfad68b72e0f1dbcc960b85bbbf75e3f6b5a0e232dfadc373"
VERDICT="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
ROOTS=set(rm.ROOTS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"member_ownership_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"member_ownership_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.mc.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"]
    expected={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==rm.GROUP for m in g["members"]}-base-set(prior)
    assert ROOTS<=expected and ROOTS==set(report["models"])=={int(v) for v in report["records"]}
    assert len(report["models"])==4 and len(report["cases"])==128
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in ROOTS for s in range(32)}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.bs.digest(data)==rm.mc.lift.SHA
    _,symbols=rm.mc.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187d-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"member_ownership_evidence.json").read_bytes()==evidence
        assert (out/"member_ownership_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"member_ownership_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"member_ownership_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v in defined and v not in base and v not in prior and v not in rm.baseline.EXCLUDED
        d=report["descriptors"][str(v)];assert d["rtti_path"]
        objects=["initialized_typed_receiver_and_nonterminal_reference_count","exact_primary_vptr_stores_and_original_member_base_calls","actual_atomic_exchange_and_nonterminal_decrement","normal_return_no_terminal_release_or_unwind"]
        if d["point"].get("direct_D1_only"):
            assert d["point"]["same_owner_slots"]
            objects+=["direct_D1_only_exact_owner_primary_D2_D0_slots"]
        if v==rm.ROOTS[2]:objects+=["nested_SessionInfo_member_at_plus16_and_smartptr_at_plus32"]
        new[v]=dict(elf_va=f"{v:08x}",model="MemberOwnershipModel::Destroy",native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks="[]")
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==75 and len(union)==30623 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2400
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==76
    summary=dict(elf_sha256=rm.mc.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30619,new_roots_this_run=len(new),new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
