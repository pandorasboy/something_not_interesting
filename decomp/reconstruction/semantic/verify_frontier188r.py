#!/usr/bin/env python3
"""Independent Frontier188r render Boolean tail forwarding replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import render_bool_tail as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16896341248
EVIDENCE_SHA="a4cf7137e9756801b79e355044b40fac7de56272e79f569613b54d02ae3b034d"
FIXTURES_SHA="d8b7af31641c4a8f0dd4782d283ed42167525ae5e963b9e6e5701dffdf338e5c"
VERDICT_SHA="41c60e2dd6fd84b73476d3b3010da730bae6ea1216ea181d3780aa9fb10ab13e"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"render_bool_tail_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"render_bool_tail_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"9 distinct roots, 288 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT and not report["rejected"]
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==9 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==288 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert {d["target"] for d in desc.values()}==set(fc.TARGETS.values()) and not set(fc.TARGETS.values())&(base|set(prior)|roots)
    assert len({c["target"] for c in report["cases"]})==3
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and d["target"]==fc.TARGETS[v]
        assert d["target_name"]==current[d["target"]]["name"] and d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"])
        assert d["rtti_path"]==["_ZTI"+str(len(d["owner"]))+d["owner"],"_ZTI25GenericAvatarRenderObject"]
        assert d["root_slot"]["target_va"]==v and d["binding"]["target_va"]==d["target"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);rec=d["binding"];slot=bias+rec["slot_va"];target=bias+d["target"]
        assert len(x)==102 and len(y)==100 and x[:5]==[v,seed,bias,slot,fc.OBJ+64]
        assert x[5]==fc.SP and x[6]==(seed//2)<<28 and x[7]==x[4] and x[37]==fc.STOP
        assert c["target"]==d["target"] and c["trace"]==[v,v+4,*range(rec["branch_va"],rec["branch_va"]+16,4)]
        assert c["reads"]==list(range(slot,slot+8)) and not c["writes"]
        gp=x[7:38];gp[4]&=1;gp[16]=slot;gp[17]=target
        assert y==[target,x[5],x[6],*gp,*x[38:],8,0]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188r-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"render_bool_tail.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"render_bool_tail_evidence.json").read_bytes()==evidence
        assert (out/"render_bool_tail_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"render_bool_tail_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"render_bool_tail_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_named_render_tail_forwarding","unique_zero_offset_RTTI_inheritance_path","exact_defined_base_method_signature_and_relocation","boolean_low_bit_normalization","all_other_GP_and_FP_arguments_preserved","no_render_target_execution_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="RenderBooleanTailModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==187 and len(union)==31042 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==5984
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==188
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31033,new_roots_this_run=9,new_native_compiled_cases_this_run=288,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
