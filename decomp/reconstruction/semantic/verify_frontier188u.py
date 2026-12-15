#!/usr/bin/env python3
"""Independent Frontier188u guarded frame-indexed render replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import guarded_frame_render as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16897084650
EVIDENCE_SHA="919d055b531a31e491a9e2bd26a1b8fa1dc46dca679565ba7df95b737da6a058"
FIXTURES_SHA="5d1112759d72f3879d93b4947251db9bf6de4994c748a64340208d3337f07a0b"
VERDICT_SHA="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"guarded_frame_render_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"guarded_frame_render_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==4 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==128 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"] and {d["target"] for d in desc.values()}==set(fc.TARGETS.values()) and not set(fc.TARGETS.values())&(base|set(prior)|roots)
    assert sum(c["dispatch"] for c in report["cases"])==64
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and d["target"]==fc.TARGETS[v]
        assert d["target_name"]==current[d["target"]]["name"] and d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"])
        assert d["rtti_path"][0]=="_ZTI"+str(len(d["owner"]))+d["owner"] and d["rtti_path"][-1]=="_ZTI25GenericAvatarRenderObject"
        assert d["root_slot"]["target_va"]==v and d["binding"]["target_va"]==d["target"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);rec=d["binding"];slot=bias+rec["slot_va"];target=bias+d["target"]
        assert len(x)==121 and len(y)==100 and x[:5]==[v,seed,bias,slot,fc.OBJ+64]
        begin,end,index=x[6:9];assert x[5]==fc.SP and x[9]==(seed//2)<<28 and x[10]==x[4] and x[40]==fc.STOP
        count=(end-begin)//8;assert end>=begin and (end-begin)%8==0 and 0<=index<=0x7fffffff and (count,index)==fc.MODES[seed//2]
        dispatch=index<count;assert dispatch==c["dispatch"] and c["target"]==(d["target"] if dispatch else 0)
        assert c["trace"]==[*range(v,v+24,4)]+([*range(v+24,v+40,4),*range(rec["branch_va"],rec["branch_va"]+16,4)] if dispatch else [v+40])
        reads=fc.span(x[4]+0xd0,16)|fc.span(x[4]+0x100,4)|(fc.span(begin+8*index,8)|fc.span(slot,8) if dispatch else set())
        assert c["reads"]==sorted(reads) and not c["writes"]
        gp=x[10:41];gp[8]=begin;gp[9]=index;gp[10]=count
        if dispatch:
            gp[8]+=index*8;gp[4:6]=x[105+2*index:107+2*index];gp[3]&=1;gp[16]=slot;gp[17]=target
        flags=(int(index<count)<<31)|(int(index==count)<<30)|(int(index>=count)<<29)
        assert y==[target if dispatch else fc.STOP,x[5],flags,*gp,*x[41:105],len(reads),0]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188u-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"guarded_frame_render.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"guarded_frame_render_evidence.json").read_bytes()==evidence
        assert (out/"guarded_frame_render_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"guarded_frame_render_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"guarded_frame_render_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_frame_indexed_render_wrapper","unique_zero_offset_RTTI_inheritance_path","exact_defined_base_method_signature_and_relocation","nonnegative_signed_index_and_aligned_bounded_frame_storage","exact_bounds_return_or_selected_frame_tail_entry","no_negative_index_malformed_storage_target_execution_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="GuardedFrameRenderModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==201 and len(union)==31056 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==6432
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==202
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31052,new_roots_this_run=4,new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
