#!/usr/bin/env python3
"""Independent Frontier188x matrix sret tail forwarding replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import mat4_tail_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16903500523
EVIDENCE_SHA="09e35fa818fae100c3af3553c90ae9bc539069d870f78a7043b7148f441db290"
FIXTURES_SHA="62006001f1ab5ea2b31022db70a9c522369cca2977a4752a78315faf6b178d03"
VERDICT_SHA="43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"mat4_tail_copy_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"mat4_tail_copy_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"8 distinct roots, 256 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==8 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==256 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert {d["target"] for d in desc.values()}=={fc.TARGETS[v] for v in roots}
    assert not report["rejected"]
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and d["target"]==fc.TARGETS[v]
        assert d["target_name"]==current[d["target"]]["name"] and d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"])
        assert d["multiply"]==(len(d["words"])==12) and len(d["words"]) in (10,12)
        assert d["binding"]["kind"]=="defined_plt" and d["binding"]["target_va"]==d["target"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);target=bias+d["target"];slot=bias+d["binding"]["slot_va"];plt=d["binding"]["branch_va"]
        assert len(x)==119 and len(y)==108 and x[:3]==[v,seed,bias]
        src,other,dst,sp,flags=x[3:8];gp=x[8:39];fp=x[39:103];source=x[103:111]
        assert sp==fc.SP and flags==(seed//2)<<28 and gp[8]==dst and gp[30]==fc.STOP
        assert src==fc.BUF+16*(seed//2%4) and other==fc.ARG+16*(seed//2%3) and dst==fc.OBJ+16*(seed//2%5)
        assert len({src,other,dst})==3 and c["target"]==d["target"]
        assert c["trace"]==[*range(v,v+4*len(d["words"]),4),*range(plt,plt+16,4)]
        rd=fc.span(src,64)|fc.span(slot,8);wr=fc.span(dst,64)
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        if d["multiply"]:
            assert gp[:2]==[other,src];gp[1]=gp[9]=other
        else:assert gp[0]==src
        gp[0]=dst;gp[16]=slot;gp[17]=target;fp[:2]=source[6:8]
        assert y==[target,sp,flags,*gp,*fp,*source,72,64]
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188x-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"mat4_tail_copy.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"mat4_tail_copy_evidence.json").read_bytes()==evidence
        assert (out/"mat4_tail_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"mat4_tail_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"mat4_tail_copy_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_matrix_sret_copy","CL_Mat4_int_or_float_exact_symbol","disjoint_aligned_64_byte_storage","exact_64_byte_copy_and_GOT_access","exact_typed_tail_entry_all_registers","no_target_execution_or_arithmetic_claim"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="Mat4TailCopyModel::CopyForward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==210 and len(union)==31065 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==6720
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==211
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31057,new_roots_this_run=8,new_native_compiled_cases_this_run=256,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
