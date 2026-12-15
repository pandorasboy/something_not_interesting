#!/usr/bin/env python3
"""Independent audit of GuardianArmor typed lookup and concrete child closures."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,concurrent.futures,importlib
import guardian_lookup as gl
import guardian_shutdown as gs
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
SPECS=(
 ("guardian_lookup",16863551506,"84a953b84b5012416ffe35dead53c9e3282269b89ab159455f62c11603b0b665","980eb678a42a99b3cf17c0d5ac57b0acbda82e6f734bf69df4767854748b6471","f89551d97da2c92f1c06cb5a6d0081ec9fbbec5a81cd67f37aa406ee9c28ada7"),
 ("guardian_shutdown",16864241760,"60423028d0a1981d244702d38aad5c7479dd65a8d0a81be16a4b584f248e9e61","61e18d2b8053dcac83e05847729d58de1f07547f9297f708daeff4831210bfe0","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"))
EXPECTED=({0x11a5edc},{0x11a3c34,0x11a4a94,0x11a53d0,0x11a40b0,0x11a4d4c})
def replay(spec,i,index):
    name,artifact,esh,fsh,vsh=spec
    assert name in ("guardian_lookup","guardian_shutdown")
    rm=importlib.import_module(name)
    evidence=pinned(i/name/(name+"_evidence.json"),esh);report=json.loads(evidence)
    fixtures=pinned(i/name/(name+"_fixtures.txt"),fsh);verdict=pinned(i/name/"compiled-native-result.txt",vsh)
    roots=set(rm.ROOTS);n=len(roots);assert roots==EXPECTED[index]
    assert verdict==f"{n} distinct {'root' if n==1 else 'roots'}, {n*32} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==gl.lift.SHA and report["source_catalog_artifact"]==gl.baseline.CATALOG and report["source_delta_artifact"]==gl.PARENT and report["source_inspection_artifact"]==rm.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==roots and len(report["models"])==n
    cases=report["cases"];assert len(cases)==n*32 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in roots for s in range(32)}
    desc=report["descriptor"]["descriptors"][str(gs.ROOT)]
    assert desc["getter"]==gs.GET and desc["state"]["kind"]=="single" and desc["state"]["bases"][0]["typeinfo"]["symbol"]=="_ZTI9AvROState" and desc["primary_slot"]==desc["point"]+0x140
    if index==0:
        assert sum(c["atomic"] for c in cases)==sum(c["collision"] for c in cases)==16
        assert sum(c["events"].count(gl.CAST) for c in cases)==sum(c["events"].count(gl.SI) for c in cases)==32
        assert all(c["result"][0]==c["inputs"][4]+1 and c["resets"]==0 for c in cases)
    else:
        d=report["descriptor"]
        assert d["special_child"]=="royal" and d["children"]["royal"]["shutdown"]["target_va"]==gs.ROYAL and d["children"]["armor"]["shutdown"]["target_va"]==gs.ARMOR
        assert d["children"]["royal"]["punch"]["target_va"]==gs.RP and d["children"]["armor"]["punch"]["target_va"]==gs.AP
        assert sum(c["enabled"] for c in cases)==16 and sum(not c["inputs"][3] for c in cases)==2
        assert sum(c["resets"] for c in cases)==172 and sum(c["events"].count(gl.TOGGLE) for c in cases)==964
        assert sum(c["events"].count(gl.WORLDGET) for c in cases)==396
        assert sum(c["events"].count(gl.CAST) for c in cases)==sum(c["events"].count(gl.SI) for c in cases)==30
        assert sum(len(c["reference_sites"]) for c in cases if c["atomic"])==304 and sum(len(c["reference_sites"]) for c in cases if not c["atomic"])==292
        assert all(c["result"][0]==c["inputs"][4] for c in cases)
        assert all(c["resets"]==0 for c in cases if c["enabled"])
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187p-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/(name+"_evidence.json")).read_bytes()==evidence
        assert (out/(name+"_fixtures.txt")).read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(name+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/(name+"_fixtures.txt"))])==verdict
    return roots
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=gl.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert gl.digest(data)==gl.lift.SHA
    _,symbols=gl.lift.read_elf(data)
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(replay,spec,i,index) for index,spec in enumerate(SPECS)]
        results=[f.result() for f in futures]
    assert tuple(results)==EXPECTED
    roots=set.union(*results)
    assert len(roots)==sum(map(len,results))==6 and roots<=defined-base-set(prior) and not roots&gl.baseline.EXCLUDED
    new={}
    for v in sorted(roots):
        assert v in symbols
        objects=["initialized_existing_signed_key_state_hash_bucket","exact_concrete_single_base_AvROState_RTTI_and_original_dynamic_cast_SI_dispatch","original_atomic_or_plain_shared_count_retain"] if v in (gs.GET,gs.ROOT) else []
        if v!=gs.GET:
            objects+=["exact_concrete_child_primary_vtable_construction_GOT_identity_and_original_dispatch","original_world_logic_global_binding_and_particle_handle_disable","valid_invalid_index_tag_generation_checks_and_original_InitVars","original_surviving_shared_count_retain_release_where_called"]
            if v in (gs.RP,gs.AP):objects+=["direct_enabled_existing_matching_handles_no_creation"]
            if v==gs.ROOT:objects+=["generic_pointer_store_and_null_data_early_return"]
        objects+=["normal_return_no_insertion_allocation_creation_terminal_release_unwind_or_concurrency"]
        model="AvatarExistingStateModel::GetTypedState" if v==gs.GET else "GuardianArmorShutdownModel::ToggleExistingPunchEmitters" if v in (gs.RP,gs.AP) else "GuardianArmorShutdownModel::DisableExistingState"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==157 and len(union)==30705 and union<=defined and not base&set(ledger) and not gl.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==5024
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==158
    summary=dict(elf_sha256=gl.lift.SHA,parent_catalog_artifact=gl.baseline.CATALOG,parent_inventory_sha256=gl.baseline.INV_SHA,source_delta_artifact=gl.PARENT,source_evidence_artifacts=[s[1] for s in SPECS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30699,new_roots_this_run=len(new),new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(gl.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=gl.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
