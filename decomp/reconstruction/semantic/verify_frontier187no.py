#!/usr/bin/env python3
"""Independent audit of actual shared-state and ZombieHorse shutdown closures."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,concurrent.futures,importlib
import particle_shutdown as ps
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
SPECS=(
 ("particle_shutdown",16861364761,"27869bc4abcda0cdabf4f0a5917f510eafd3f67de07ce84e17126426ea444243","bfb2172cfe13d1a9a969b5a9e6312f5fcfc1d4dc49363d99788947628c4d8693","9f28dcf354d6a5d299e85b805e77fe475f3e678242b9d7875bfd049ae3d7a069"),
 ("zombie_shutdown",16862581553,"41a3050d8fa3b253386d5c3c77747eea6c5b790890682d8fe37994c350774ccf","28a9b20be5a6288dbbdd6b6926cb90dd1dd365cf6ac45feacf999a4100e33b01","3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"))
SHUTDOWNS={0x107cd40,0x114f418,0x118db90,0x118e764,0x119d5b4,0x11aa29c,0x11b4900,0x11c8d30,0x11cca70,0x11d07b8}
GETS={0x107cfcc,0x114fce4,0x118de1c,0x118e9d4,0x119d82c,0x11aa5e8,0x11b4e64,0x11c93d4,0x11ccdd0,0x11d0a08}
EXPECTED=(SHUTDOWNS|GETS,{0x1113ad4})
def replay(spec,i,index):
    name,artifact,esh,fsh,vsh=spec
    assert name in ("particle_shutdown","zombie_shutdown")
    rm=importlib.import_module(name)
    evidence=pinned(i/name/(name+"_evidence.json"),esh);report=json.loads(evidence)
    fixtures=pinned(i/name/(name+"_fixtures.txt"),fsh);verdict=pinned(i/name/"compiled-native-result.txt",vsh)
    roots=set(rm.ROOTS);n=len(roots);assert roots==EXPECTED[index]
    assert verdict==f"{n} distinct roots, {n*32} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==ps.lift.SHA and report["source_catalog_artifact"]==ps.baseline.CATALOG and report["source_delta_artifact"]==ps.PARENT and report["source_inspection_artifact"]==ps.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==roots and len(report["models"])==n
    cases=report["cases"];assert len(cases)==n*32 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in roots for s in range(32)}
    if index==0:
        desc=report["descriptor"]["descriptors"];assert {int(v) for v in desc}==SHUTDOWNS and {d["getter"] for d in desc.values()}==GETS
        assert all(d["state"]["kind"]=="single" and d["state"]["bases"][0]["typeinfo"]["symbol"]=="_ZTI9AvROState" and d["primary_slot"]==d["point"]+0x140 for d in desc.values())
        assert sum(not c["inputs"][3] for c in cases)==20
        assert sum(c["atomic"] and c["inputs"][3] for c in cases)==320
        assert sum(not c["atomic"] and c["inputs"][3] for c in cases)==300
        assert sum(c["collision"] and c["inputs"][3] for c in cases)==320
        assert sum(c["events"].count(ps.CAST) for c in cases)==sum(c["events"].count(ps.SI) for c in cases)==620
        assert sum(c["events"].count(ps.TOGGLE) for c in cases)==990 and sum(c["resets"] for c in cases)==198
        assert all(c["result"][0]==c["inputs"][4]+int(c["va"] in GETS) for c in cases)
    else:
        assert sum(c["embedded_reset"] for c in cases)==16 and sum(c["collision"] for c in cases)==16
        assert sum(c["events"].count(rm.SAFE) for c in cases)==64 and sum(c["resets"] for c in cases)==64
        assert sum((c["inputs"][3]>=32)+(c["inputs"][4]>=32) for c in cases)==16
        assert all(c["result"][:3]==[rm.DATA,0xffffffff if c["inputs"][4]<32 else c["inputs"][4],0xffffffff if c["inputs"][3]<32 else c["inputs"][3]] for c in cases)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187no-") as tmp:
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
    current,defined,base,ledger,rank=ps.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert ps.digest(data)==ps.lift.SHA
    _,symbols=ps.lift.read_elf(data)
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(replay,spec,i,index) for index,spec in enumerate(SPECS)]
        results=[f.result() for f in futures]
    assert tuple(results)==EXPECTED
    roots=set.union(*results)
    assert len(roots)==sum(map(len,results))==21 and roots<=defined-base-set(prior) and not roots&ps.baseline.EXCLUDED
    new={}
    for v in sorted(roots):
        assert v in symbols
        if v in SHUTDOWNS|GETS:
            objects=["initialized_existing_signed_key_state_hash_bucket","exact_concrete_single_base_AvROState_RTTI_and_original_dynamic_cast_SI_dispatch","original_atomic_or_plain_shared_count_retain","normal_return_no_insertion_allocation_terminal_release_unwind_or_concurrency"]
            if v in SHUTDOWNS:
                objects+=["exact_concrete_primary_renderer_and_null_data_path","original_world_logic_global_binding_and_particle_handle_disable","valid_invalid_index_tag_generation_checks_and_original_InitVars","original_temporary_surviving_shared_count_release"]
                model="ClothingParticleShutdownModel::DisableExistingState"
            else:model="AvatarExistingStateModel::GetTypedState"
        else:
            objects=["initialized_nonnull_ZombieHorse_renderer_and_existing_pointer_key_cached_state","original_world_logic_global_binding_and_safe_pool_lookup","original_conditional_embedded_and_valid_pool_InitVars","invalid_indices_preserved","no_insertion_allocation_unwind_or_concurrency"]
            model="ZombieHorseShutdownModel::DisableCachedEmitters"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==151 and len(union)==30699 and union<=defined and not base&set(ledger) and not ps.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==4832
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==152
    summary=dict(elf_sha256=ps.lift.SHA,parent_catalog_artifact=ps.baseline.CATALOG,parent_inventory_sha256=ps.baseline.INV_SHA,source_delta_artifact=ps.PARENT,source_evidence_artifacts=[s[1] for s in SPECS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30678,new_roots_this_run=len(new),new_native_compiled_cases_this_run=672,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(ps.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=ps.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
