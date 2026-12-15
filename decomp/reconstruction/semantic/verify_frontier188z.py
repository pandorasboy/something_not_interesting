#!/usr/bin/env python3
"""Independent Frontier188z exact BGFX typed tail-entry replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_typed_tail as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16905580614
EVIDENCE_SHA="d494d67100b9b5c1fb9aa76558866d9e4e71e336d838920b3d721f746bc6964c"
FIXTURES_SHA="cc8ee6253824cd4c7283c08097044ff0c0742ecb9ab00da6e4afa57706d8995c"
VERDICT_SHA="21445321bbabb5b97d0036036bdd06d7cd102e13e93875695078886de17b3469"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_typed_tail_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_typed_tail_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"19 distinct roots, 608 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==19 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==608 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        t,slot,mode,rname,tname=fc.PLANS[v]
        assert d["root"]==v and d["name"]==current[v]["name"]==rname and d["target"]==t
        assert d["target_name"]==current[t]["name"]==tname and d["target_size"]==int(current[t]["symbol_extent_bytes"])
        assert d["mode"]==mode and len(d["words"])==(6 if mode else 2)
        assert d["binding"]["kind"]=="defined_plt" and d["binding"]["target_va"]==t and d["binding"]["slot_va"]==slot
        if mode:
            assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        else:assert d["context"] is None
        if mode==1:assert t not in base|set(prior)|roots
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);t,sl,mode,_,_=fc.PLANS[v];target=bias+t;slot=bias+sl;plt=d["binding"]["branch_va"]
        assert len(x)==101 and len(y)==100 and x[:3]==[v,seed,bias]
        ctx,sp,flags=x[3:6];gp=x[6:37];fp=x[37:101]
        assert ctx==fc.OBJ+64+0x1000*(seed//2%4) and sp==fc.SP and flags==(seed//2)<<28 and gp[30]==fc.STOP
        assert c["target"]==t and c["trace"]==[*range(v,v+4*len(d["words"]),4),*range(plt,plt+16,4)]
        rd=fc.span(slot,8)|(fc.span(bias+fc.SLOT,8) if mode else set())
        assert c["reads"]==sorted(rd) and not c["writes"]
        handle=gp[0]
        if mode:gp[0]=gp[8]=ctx;gp[1]=handle&(0xffff if mode==1 else 1)
        else:gp[0]&=0xffff
        gp[16]=slot;gp[17]=target
        assert y==[target,sp,flags,*gp,*fp,len(rd),0]
        counts[mode]+=1
    assert counts=={0:160,1:320,2:128}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188z-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_typed_tail.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_typed_tail_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_typed_tail_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_typed_tail_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_typed_tail_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_BGFX_typed_tail_forwarder","exact_handle_16_bit_or_Boolean_1_bit_normalization","exact_defined_symbol_and_JUMP_SLOT_target_entry","synthetic_initialized_original_BSS_context_slot" if d["mode"] else "no_context_load","exact_all_register_and_memory_read_state","no_target_execution_resource_destruction_or_GPU"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxTypedTailModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==240 and len(union)==31095 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==7680
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==241
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31076,new_roots_this_run=19,new_native_compiled_cases_this_run=608,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
