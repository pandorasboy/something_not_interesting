#!/usr/bin/env python3
"""Independent audit of initialized cache and original vehicle predicates."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import offset_cache as oc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16864818606
EXPECTED={0xfe75f0,0xfe76f8,0xb5144c,0xb51c80,0xb53f60,0xe08924,0xe08a00}
def replay(i):
    name="offset_cache"
    evidence=pinned(i/name/"offset_cache_evidence.json","ad9773a0598f81414f065533d522111597f773ad2522376240cfc4bc0ab4d711")
    fixtures=pinned(i/name/"offset_cache_fixtures.txt","7b4fb71e2874654ab79ac51a675bc63f247cc8f408ee67808d71d621fcdcd356")
    verdict=pinned(i/name/"compiled-native-result.txt","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36")
    assert verdict==b"7 distinct roots, 224 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==oc.lift.SHA and report["source_catalog_artifact"]==oc.baseline.CATALOG and report["source_delta_artifact"]==oc.PARENT and report["source_inspection_artifact"]==oc.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==EXPECTED==set(oc.ROOTS) and len(report["models"])==7
    cases=report["cases"];assert len(cases)==224 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in EXPECTED for s in range(32)}
    d=report["descriptor"]
    assert tuple(d["car_items"])==oc.CARS and tuple(d["horse_items"])==oc.HORSES
    assert len(d["tables"])==4 and [x["owner"] for x in d["tables"]]==list(oc.OWNERS)
    for t,targets in zip(d["tables"],oc.TARGETS):
        assert tuple(s["target_va"] for s in t["slots"])==targets
        assert t["path"][-1]=="_ZTI18AvatarRenderObject"
    by=lambda v:[c for c in cases if c["va"]==v]
    assert sum(c["result"][0]!=0 for c in by(oc.CACHEGET))==24
    assert sum(c["events"].count(oc.MANAGER) for c in by(oc.CACHEGET))==6
    assert sum(c["result"][0] for c in by(oc.VEHICLE))==6
    assert sum(c["result"][0] for c in by(oc.RIDING))==22
    assert sum(c["result"][0] for c in by(oc.SURFING))==10
    assert sum(c["virtual_calls"] for c in by(oc.RIDING))==36 and sum(c["virtual_calls"] for c in by(oc.SURFING))==42
    assert all(not c["writes"] for c in cases)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187q-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        oc.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"offset_cache_evidence.json").read_bytes()==evidence
        assert (out/"offset_cache_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"offset_cache_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"offset_cache_fixtures.txt")])==verdict
    return EXPECTED
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=oc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert oc.digest(data)==oc.lift.SHA
    _,symbols=oc.lift.read_elf(data)
    roots=replay(i)
    assert len(roots)==7 and roots<=defined-base-set(prior) and not roots&oc.baseline.EXCLUDED
    names={oc.GET:"AvatarRenderCacheModel::GetInitialized",oc.CACHEGET:"AvatarRenderCacheModel::FindExistingOrAbsent",oc.CAR:"VehicleItemTypesModel::GetInitializedCars",oc.HORSE:"VehicleItemTypesModel::GetInitializedHorses",oc.VEHICLE:"VehicleItemTypesModel::IsVehicle",oc.RIDING:"AvatarVehiclePredicateModel::IsRiding",oc.SURFING:"AvatarVehiclePredicateModel::IsSurfingOrSkating"}
    new={}
    for v in sorted(roots):
        assert v in symbols
        objects=["initialized_objects_and_original_instructions","normal_return_no_lazy_initialization_allocation_insertion_or_concurrency"]
        if v in (oc.GET,oc.CACHEGET,oc.RIDING,oc.SURFING):objects+=["exact_cache_global_binding"]
        if v in (oc.CACHEGET,oc.RIDING,oc.SURFING):objects+=["signed_key_tree_hit_zero_or_missing_with_empty_item_manager"]
        if v in (oc.CAR,oc.HORSE,oc.VEHICLE,oc.RIDING):objects+=["initialized_nonempty_static_vehicle_vectors_exact_constant_sequences"]
        if v in (oc.RIDING,oc.SURFING):objects+=["exact_original_concrete_primary_vehicle_surf_skate_slots","local_or_net_clothing"]
        new[v]=dict(elf_va=f"{v:08x}",model=names[v],native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==164 and len(union)==30712 and union<=defined and not base&set(ledger) and not oc.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==5248
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==165
    summary=dict(elf_sha256=oc.lift.SHA,parent_catalog_artifact=oc.baseline.CATALOG,parent_inventory_sha256=oc.baseline.INV_SHA,source_delta_artifact=oc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30705,new_roots_this_run=len(new),new_native_compiled_cases_this_run=224,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(oc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=oc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
