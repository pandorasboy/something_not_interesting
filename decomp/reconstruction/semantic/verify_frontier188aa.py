#!/usr/bin/env python3
"""Independent Frontier188aa BGFX buffer forwarding replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_buffer_forward as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16906091655
EVIDENCE_SHA="1db2edae4673305f78c7f5ef9fb295e44b07e2e7c6780a38bfaa05c2a61104c7"
FIXTURES_SHA="6423c21dcc9bdc13245042621d70c5f834ae964c11bd5807c8f533a32d1177ac"
VERDICT_SHA="4140c88fd85f51d95871f081f54d64e8e7d6a841b555ecc20c68626640b96a5b"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_buffer_forward_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_buffer_forward_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"12 distinct roots, 384 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==12 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==384 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        t,slot,mode,rname,tname=fc.PLANS[v]
        assert d["root"]==v and d["name"]==current[v]["name"]==rname and d["target"]==t
        assert d["target_name"]==current[t]["name"]==tname and d["target_size"]==int(current[t]["symbol_extent_bytes"])
        assert d["mode"]==mode and len(d["words"])==(11,13,15)[mode] and d["call_offset"]==(40,36,44)[mode]
        assert d["binding"]["kind"]=="defined_plt" and d["binding"]["target_va"]==t and d["binding"]["slot_va"]==slot
        assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        assert t not in roots
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);t,sl,mode,_,_=fc.PLANS[v];target=bias+t;slot=bias+sl;plt=d["binding"]["branch_va"];off=d["call_offset"]
        assert len(x)==102 and len(y)==198 and x[:3]==[v,seed,bias]
        ctx,sp,flags,supplied=x[3:7];gp=x[7:38];fp=x[38:102]
        assert ctx==fc.OBJ+64+0x1000*(seed//2%4) and sp==fc.SP and flags==(seed//2)<<28 and gp[30]==fc.STOP
        want_trace=[*range(v,v+off+4,4),*range(plt,plt+16,4)]
        rd=fc.span(slot,8)|fc.span(bias+fc.SLOT,8);wr=set()
        if mode:
            want_trace+=list(range(v+off+4,v+4*len(d["words"]),4))
            rd|=fc.span(sp-16,8);wr=fc.span(sp-16,8)
        assert c["target"]==t and c["trace"]==want_trace and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        old=gp.copy();gp[0]=ctx;gp[16]=slot;gp[17]=target
        if mode==0:
            gp[1:4]=[old[0]&0xffff,old[1]&0xffffffff,old[2]]
            gp[8:12]=[old[2],ctx,gp[1],gp[2]]
        elif mode==1:
            gp[1:3]=[old[0],old[1]&0xffffffff]
            gp[8:11]=[gp[2],ctx,old[0]]
        else:
            gp[1:4]=[old[0],old[1],old[2]&0xffffffff]
            gp[8:12]=[gp[3],old[1],ctx,old[0]]
        if mode:gp[30]=bias+v+off+4
        entry=[target,sp-16 if mode else sp,flags,*gp,*fp]
        if mode:gp[0]=supplied&0xffff;gp[30]=fc.STOP
        assert y==[*entry,fc.STOP if mode else target,sp,flags,*gp,*fp,len(rd),len(wr)]
        counts[mode]+=1
    assert counts=={0:128,1:128,2:128}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188aa-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_buffer_forward.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_buffer_forward_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_buffer_forward_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_buffer_forward_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_buffer_forward_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_BGFX_buffer_forwarder","exact_16_bit_handle_and_32_bit_argument_normalization","exact_defined_symbol_and_JUMP_SLOT_target_entry","synthetic_initialized_original_BSS_context_slot","exact_all_register_and_memory_read_write_state","conditional_nonmutating_normal_return_supplied_handle" if d["mode"] else "unexecuted_tail_entry","no_allocation_resource_mutation_or_GPU_claim"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        if d["mode"]:callbacks.append("normal_return_supplied_x0_only_no_target_execution")
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxBufferForwardModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==252 and len(union)==31107 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8064
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==253
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31095,new_roots_this_run=12,new_native_compiled_cases_this_run=384,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
