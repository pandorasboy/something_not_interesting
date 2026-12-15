#!/usr/bin/env python3
"""Independent catalog187c two-member Job dispatch replay and exact cumulative union."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time
import job_two_member as rm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16855457752
EVIDENCE="b39afa0a0c9736a26c792cc088aa29fae50a14616f38fae7583c5931ded89f00"
FIXTURES="93fd255be36ecd0a6a3d251d632dddddcd789609015c2d43bf18944366d3f966"
VERDICT="7393e36242a1a0add060741c183cfc3dfc24fe2694e969a9a3fc46031833399b"
ROOTS={0x16a19d8,0x16a2050,0x16a25f4,0x16a26a8,0x16a275c,0x16a2878,0x16a2a48,0x16a3e6c,0x16a84d4,0x16a8684,0x16a8834,0x16a89e4,0x16a8f48,0x16a9064,0x16a9180}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=rm.read(i);prior=dict(ledger)
    evidence=pinned(i/"evidence"/"job_two_member_evidence.json",EVIDENCE);report=json.loads(evidence)
    fixture=pinned(i/"evidence"/"job_two_member_fixtures.txt",FIXTURES);verdict=pinned(i/"evidence"/"compiled-native-result.txt",VERDICT)
    assert verdict==b"15 distinct roots, 480 native/compiled comparisons passed\n"
    assert report["elf_sha256"]==rm.lift.SHA and report["source_catalog_artifact"]==rm.baseline.CATALOG and report["source_delta_artifact"]==rm.PARENT and report["inspection_artifact"]==rm.baseline.RANK
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["structural_rejections"] and not report["rejected"]
    expected={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==rm.GROUP for m in g["members"]}-base-set(prior)
    assert expected==ROOTS==set(report["models"])=={int(v) for v in report["descriptors"]}=={int(v) for v in report["records"]}
    assert len(report["models"])==15 and len(report["cases"])==480
    assert {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in ROOTS for s in range(32)}
    data=(i/"libgrowtopia.so").read_bytes();assert rm.digest(data)==rm.lift.SHA
    _,symbols=rm.lift.read_elf(data)
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187c-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/"job_two_member_evidence.json").read_bytes()==evidence
        assert (out/"job_two_member_fixtures.txt").read_bytes()==fixture
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"job_two_member_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"job_two_member_fixtures.txt")])==verdict
    new={}
    for v in sorted(ROOTS):
        assert v in symbols and v in defined and v not in base and v not in prior and v not in rm.baseline.EXCLUDED
        d=report["descriptors"][str(v)];assert d["kind"]==5 and d["member_offsets"]==[248,224] and d["derived_path"]
        objects=["initialized_distinct_job_and_exact_typed_pointees","exact_primary_vptr_and_zero_offset_RTTI_path","two_member_receivers_0xf8_then_0xe0","original_shared_JobUbiservicesCall_HTTP_Facade_and_auto_ptr_dispatch","normal_return_no_real_destruction_free_unwind_or_concurrency"]
        callbacks=["synthetic_defined_member:"+c["rec"]["symbol"] for c in d["derived_calls"][:2]]
        callbacks+=["synthetic_defined_base_or_member:"+c["rec"]["symbol"] for c in [*d["facade"],*d["http"],d["job_calls"][4]]]
        callbacks+=["synthetic_primary_D0:"+next(a for a in x["aliases"] if a.endswith("D0Ev")) for x in d["auto"]]
        new[v]=dict(elf_va=f"{v:08x}",model="JobTwoMemberModel::Destroy",native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==71 and len(union)==30619 and union<=defined and not base&set(ledger) and not rm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==2272
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==72
    summary=dict(elf_sha256=rm.lift.SHA,parent_catalog_artifact=rm.baseline.CATALOG,parent_inventory_sha256=rm.baseline.INV_SHA,source_delta_artifact=rm.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30604,new_roots_this_run=len(new),new_native_compiled_cases_this_run=480,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(rm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=rm.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
