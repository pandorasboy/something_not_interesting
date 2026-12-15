#!/usr/bin/env python3
"""Independent audit of actual ProfileInfo ownership and typed empty tree destructors."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,collections
import member_teardown as mt
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16868570271
PROFILE={0x14e6ab0,0x1544424,0x16aa848}
TREES={0x169f1a8,0x169f23c,0x169f2d0,0x169f92c,0x169f9c0,0x169fa54,0x169fae8,0x169fff0,0x16a0084,0x16a2560,0x16a2afc,0x16ac314,0x16abaf4,0x169ebe0,0x169ec74,0x16a075c,0x16a0d38}
EXPECTED=PROFILE|TREES
def replay(i):
    name="member_teardown"
    evidence=pinned(i/name/"member_teardown_evidence.json","e799d1c2f41438a4e0d57248bad69b74a859a2d53e3c261bed09cd4e7c95e6f7")
    fixtures=pinned(i/name/"member_teardown_fixtures.txt","6e65bc4f17ebbb2f2d098cdb239ff7872519d256bc901ca31608325802cc4194")
    verdict=pinned(i/name/"compiled-native-result.txt","9f28dcf354d6a5d299e85b805e77fe475f3e678242b9d7875bfd049ae3d7a069")
    assert verdict==b"20 distinct roots, 640 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==mt.mc.lift.SHA and report["source_catalog_artifact"]==mt.baseline.CATALOG and report["source_delta_artifact"]==mt.PARENT and report["source_inspection_artifact"]==mt.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(mt.ROOTS)
    cases=report["cases"];assert len(cases)==640 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    assert collections.Counter((len(c["fields"]),len(c["clears"]),len(c["empty_roots"])) for c in cases)=={(0,0,1):544,(5,1,0):96}
    assert sum(len(c["decrements"]) for c in cases)==342
    assert sum(len(c["fields"]) for c in cases)==480
    for c in cases:
        v=c["va"];assert c["events"][0]==v
        if v in PROFILE:
            off=0 if v==mt.PROFILE else 16
            assert c["fields"]==[off+x for x in (64,56,48,32,16)] and c["clears"]==[off+40] and not c["empty_roots"]
            assert c["events"].count(mt.PROFILE)==1 and c["events"].count(mt.CLEAR)==1
            assert c["events"].count(mt.STRING)==5 and c["trace"].count(mt.bs.DEC)==len(c["decrements"])
        else:
            offset,chain=mt.TREES[v]
            assert c["empty_roots"]==[offset+16] and c["events"]==[v,*chain,mt.REF] and not c["decrements"]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187t-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        mt.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"member_teardown_evidence.json").read_bytes()==evidence
        assert (out/"member_teardown_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"member_teardown_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"member_teardown_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=mt.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert mt.bs.digest(data)==mt.mc.lift.SHA
    _,symbols=mt.mc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==20 and roots<=defined-base-set(prior) and not roots&mt.baseline.EXCLUDED and roots<=set(symbols)
    new={}
    for v in sorted(roots):
        if v in PROFILE:
            model="ProfileInfoOwnershipModel::Destroy" if v==mt.PROFILE else "ProfileInfoOwnershipModel::DestroyEnclosing"
            domain=["actual_optional_clear_and_embedded_UserId_ProfileId_GUID_String_teardown","null_or_positive_surviving_shared_counts","normal_return_no_terminal_release_or_unwind"]
        else:
            model="TypedEmptyTreeMemberModel::Destroy"
            domain=["initialized_empty_typed_RB_tree_root_null_self_linked_extrema_count_zero","actual_member_destructor_and_tree_begin_and_null_erase","no_nonempty_tree_destruction_or_allocator_release"]
        if v!=mt.PROFILE:domain+=["exact_concrete_primary_non_deleting_destructor_and_RefCountedObject_base_vptr_stores"]
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==190 and len(union)==30738 and union<=defined and not base&set(ledger) and not mt.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==6080
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==191
    summary=dict(elf_sha256=mt.mc.lift.SHA,parent_catalog_artifact=mt.baseline.CATALOG,parent_inventory_sha256=mt.baseline.INV_SHA,source_delta_artifact=mt.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30718,new_roots_this_run=len(new),new_native_compiled_cases_this_run=640,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(mt.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=mt.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
