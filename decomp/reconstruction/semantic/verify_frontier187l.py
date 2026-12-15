#!/usr/bin/env python3
"""Independent exact replay and cumulative audit of AvatarRenderObject updates."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import avatar_update as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16859809281
EVIDENCE="be8121db1598ef69986695f3bc5d2247d060ac6e89874f0723ac7d1ede905e59"
FIXTURES="0da8bb781480a882e00893e9d55b3a1e4523099b7e491320fc9bc9c2b00bd98a"
VERDICT="9eff75baa8b0b82f9f063137fb5075e43770f043081d9259f0986635a0e5f612"
ROOTS=set(rm.ROOTS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"avatar_update_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"avatar_update_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"13 distinct roots, 416 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT and report["source_inspection_artifact"]==rm.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and ROOTS==set(report["models"])
    assert len(ROOTS)==len(report["models"])==13 and len(report["cases"])==416
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in ROOTS for s in range(32)}
    ranked={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==rm.GROUP for m in g["members"]}
    assert ROOTS==ranked|{rm.BASE} and ROOTS<=defined-base-set(prior)
    assert {int(v) for v in report["descriptor"]["tables"]}==ROOTS|set(rm.HORSES)
    assert all(t["path"][-1]=="_ZTI18AvatarRenderObject" for t in report["descriptor"]["tables"].values())
    assert sum(c["inputs"][3]==0 for c in report["cases"])==4
    assert sum(bool(c["writes"]) for c in report["cases"])==12 and all(c["va"]==rm.BASE and len(c["writes"])==8 for c in report["cases"] if c["writes"])
    assert sum(e[0]==0 for c in report["cases"] for e in c["events"])==24
    assert sum(e[0]==1 for c in report["cases"] for e in c["events"])==264
    assert all(c["va"]==rm.BASE for c in report["cases"] for e in c["events"] if e[0]==0)
    assert all(c["va"]!=rm.BASE for c in report["cases"] for e in c["events"] if e[0]==1)
    data=(i/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.lift.SHA
    _,symbols=rm.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187l-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"avatar_update_evidence.json").read_bytes()==evidence
        assert (out/"avatar_update_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"avatar_update_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"avatar_update_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v not in prior and v not in base and v not in rm.baseline.EXCLUDED
        objects=["exact_concrete_primary_receiver_and_RTTI_path","initialized_avatar_render_data","original_base_character_offset_virtual_wrapper_and_vector_length","finite_normal_signed_zero_float_scale_length_accumulation","unchanged_TLS_canary_and_guarded_memory"]
        if v==rm.BASE:
            objects+=["null_data_early_return","exact_default_zero_offset_and_conditional_two_concrete_horse_offset_returns"]
            callbacks=["synthetic_exact_RidingBull_and_CloudyHorse_GetCharacterOffsetSpecified_hidden_x8_result"]
            model="AvatarRenderUpdateModel::UpdateBase"
        else:
            objects+=["original_default_zero_offset_body","original_IsTransformed_flags_and_exact_concrete_tail_dispatch"]
            callbacks=["synthetic_exact_concrete_SwitchOffClothingParticles_nonmutating_normal_return"]
            model="AvatarRenderUpdateModel::UpdateDerived"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==128 and len(union)==30676 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==4096
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==129
    summary=dict(elf_sha256=rm.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30663,new_roots_this_run=len(new),new_native_compiled_cases_this_run=416,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
