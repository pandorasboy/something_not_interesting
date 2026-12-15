#!/usr/bin/env python3
"""Independent audit of actual horse offsets and supplemental base replay."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import horse_offset as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16860646991
EVIDENCE="03db240bf202504b68c98e58f634966028a556e113c14f190f17f0a824c3fecf"
FIXTURES="ae6e1a5e7198872d3e06a865721785e40ff81efa2190c77838b3216b3b49055f"
VERDICT="53b23884f343a8d5b4b0f87d69be3f2a9b7046e9951e6ae98f9374d5ec7fa518"
ROOTS=set(rm.ROOTS)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"horse_offset_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"horse_offset_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"2 distinct roots, 64 new native/compiled comparisons and 64 base revalidation comparisons passed\n"
    assert report["elf_sha256"]==rm.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT and report["source_inspection_artifact"]==rm.INSPECTION
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and ROOTS==set(report["models"])=={0x1015fa8,0x101b674}
    assert report["revalidated_roots"]==[rm.BASE] and rm.BASE in prior and rm.BASE not in ROOTS
    assert len(report["models"])==2 and len(report["cases"])==128
    assert {(c["va"],c["seed"]) for c in report["cases"]}==({(v,s) for v in ROOTS for s in range(32)}|{(rm.BASE,s) for s in range(64)})
    assert {int(v) for v in report["descriptor"]["tables"]}==ROOTS
    assert all(t["path"][-1]=="_ZTI18AvatarRenderObject" for t in report["descriptor"]["tables"].values())
    assert sum(c["va"]==rm.BASE and bool(c["writes"]) for c in report["cases"])==8
    assert sum(not c["inputs"][3] for c in report["cases"])==8
    assert sum(c["va"]!=rm.BASE and c["result"][3]!=0 for c in report["cases"])==28
    assert {v:sum(c["events"].count(v) for c in report["cases"]) for v in (rm.STAR,rm.CLOTH,rm.SLEEP,rm.BED,rm.GET,rm.LENGTH)}=={rm.STAR:120,rm.CLOTH:104,rm.SLEEP:72,rm.BED:40,rm.GET:60,rm.LENGTH:60}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.lift.SHA
    _,symbols=rm.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187m-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"horse_offset_evidence.json").read_bytes()==evidence
        assert (out/"horse_offset_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"horse_offset_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"horse_offset_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v in defined and v not in prior and v not in base and v not in rm.baseline.EXCLUDED
        objects=["initialized_concrete_horse_receiver_and_hidden_x8_result","null_or_initialized_avatar_render_data","original_StarFighterRenderCheck_false_argument_and_local_or_NetAvatar_clothing_selection","original_IsSleepingOnaBed_and_IsBed","exact_ordered_original_closure_and_guarded_memory"]
        new[v]=dict(elf_va=f"{v:08x}",model="HorseOffsetModel::GetCharacterOffsetSpecified",native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==130 and len(union)==30678 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==4160
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==131
    summary=dict(elf_sha256=rm.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30676,new_roots_this_run=len(new),new_native_compiled_cases_this_run=64,supplemental_base_revalidation_cases=64,supplemental_revalidated_roots=[rm.BASE],verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
