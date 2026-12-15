#!/usr/bin/env python3
"""Independent audit of remaining concrete character offsets and logic tails."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import remaining_offsets as ro
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16865713413
EXPECTED={0x1032f0c,0xff73a0,0x1114580,0xffc538,0x10411f0}
def replay(i):
    name="remaining_offsets"
    evidence=pinned(i/name/"remaining_offsets_evidence.json","9bc8a50f391ea51d5a0e4a9dd4c6c938f744cc20954a697ff33c0c6f4eb476c8")
    fixtures=pinned(i/name/"remaining_offsets_fixtures.txt","0b381caf895d7112f2b2b3ec654b75906ccc25ff4889eaa1d8092bae16e63c2d")
    verdict=pinned(i/name/"compiled-native-result.txt","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512")
    assert verdict==b"5 distinct roots, 160 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==ro.lift.SHA and report["source_catalog_artifact"]==ro.baseline.CATALOG and report["source_delta_artifact"]==ro.PARENT and report["source_inspection_artifact"]==ro.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(ro.ROOTS) and len(report["models"])==5
    cases=report["cases"];assert len(cases)==160 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    d=report["descriptor"]
    assert d["literals"][str(ro.NEW)]==dict(addr=0x180f1a0,bytes=[0,0,0,0,0,0,64,192])
    assert d["literals"][str(ro.RAD)]==dict(addr=0x18105a0,bytes=[0,0,0,0,0,0,128,192])
    for v,n in ((ro.RAPTOR,"_ZTI16RaptorLegsLogics"),(ro.SPRINGLOG,"_ZTI17SpringyLegsLogics")):
        q=d["logic"][str(v)];assert q["state"]["symbol"]==n and q["base"]["symbol"]=="_ZTI24AvatarRenderObjectLogics" and q["state"]["kind"]=="single"
        assert q["si_slot"]["target_va"]==ro.SI
    by=lambda v:[c for c in cases if c["va"]==v]
    for v,nonzero in ((ro.RAD,10),(ro.RAPTOR,20),(ro.SPRINGLOG,20),(ro.NEW,14),(ro.SPRING,10)):
        assert sum(any(c["result"]) for c in by(v))==nonzero
    assert sum(c["events"].count(ro.CAST) for c in cases)==sum(c["events"].count(ro.SI) for c in cases)==44
    assert sum(c["events"].count(ro.RIDING) for c in cases)==80
    assert sum(c["events"].count(ro.SURFING) for c in cases)==50
    assert sum(c["events"].count(ro.RAPTOR)+c["events"].count(ro.SPRINGLOG) for c in cases)==108
    assert all(c["writes"]==list(range(ro.OUT,ro.OUT+8)) for c in cases)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187r-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        ro.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"remaining_offsets_evidence.json").read_bytes()==evidence
        assert (out/"remaining_offsets_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"remaining_offsets_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"remaining_offsets_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=ro.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert ro.digest(data)==ro.lift.SHA
    _,symbols=ro.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==5 and roots<=defined-base-set(prior) and not roots&ro.baseline.EXCLUDED
    new={}
    for v in sorted(roots):
        assert v in symbols
        objects=["initialized_original_render_and_logic_receivers","original_cache_and_vehicle_predicate_closures","local_or_transmutated_clothing_and_sleep_bed_checks","hidden_x8_exact_two_float_words","normal_return_no_lazy_initialization_allocation_insertion_arbitrary_dynamic_type_or_concurrency"]
        if v==ro.RAD:objects+=["immutable_initial_offset_and_finite_nonzero_dyadic_scale_division"]
        if v in (ro.NEW,ro.SPRING):objects+=["exact_primary_renderer_identity","signed_key_logic_tree_hit_or_missing","exact_concrete_logic_single_inheritance_RTTI_original_dynamic_cast_and_tail"]
        if v in (ro.RAPTOR,ro.SPRINGLOG):objects+=["initialized_logic_offset_member_and_clothing_exclusion_predicates"]
        model="AvatarCharacterOffsetModel::RadicalRollerRiders" if v==ro.RAD else "AvatarCharacterOffsetModel::GetTypedLogicOffset" if v in (ro.NEW,ro.SPRING) else "AvatarCharacterOffsetModel::LogicOffset"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==169 and len(union)==30717 and union<=defined and not base&set(ledger) and not ro.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==5408
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==170
    summary=dict(elf_sha256=ro.lift.SHA,parent_catalog_artifact=ro.baseline.CATALOG,parent_inventory_sha256=ro.baseline.INV_SHA,source_delta_artifact=ro.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30712,new_roots_this_run=len(new),new_native_compiled_cases_this_run=160,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(ro.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=ro.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
