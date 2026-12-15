#!/usr/bin/env python3
"""Independent Frontier188ah BGFX deferred-release queue and palette state replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_locked_state as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16908858755
EVIDENCE_SHA="7fa3262f2fbd34f8334130d30ebe394a6eb27aff97ac80f2178232138364c02e"
FIXTURES_SHA="3ac96320e0b7092b66898c4ae1e57be302702151f9279cdf24c8ca52abd04f27"
VERDICT_SHA="43dd4205d33c22b831498287a79a98cf981148f07f77842c854d87ff0f2c0567"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_locked_state_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_locked_state_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"8 distinct roots, 256 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==8 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==256 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        mode=d["mode"];palette=mode==3;assert d["root"]==v and d["name"]==current[v]["name"] and v in fc.ROOTSETS[mode] and len(d["words"])==(28 if palette else 22)
        assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        assert d["count_offset"]==fc.COUNTOFF[mode] and d["data_offset"]==fc.DATAOFF[mode]
        plan=[fc.LOCK,fc.COPY,fc.UNLOCK] if palette else [fc.LOCK,fc.UNLOCK]
        assert [x["target_va"] for x in d["bindings"]]==plan and set(d["helpers"])==set(map(str,plan))
        for t,rec in zip(plan,d["bindings"]):
            h=d["helpers"][str(t)]
            assert t in base and t not in roots and h["va"]==t and len(h["words"])==1
            assert rec["kind"]=="defined_plt" and rec["symbol"]==fc.HELPERS[t][0]
            assert h["binding"]["kind"]=="import_plt" and h["binding"]["symbol"]==fc.HELPERS[t][1] and h["import_va"]==fc.HELPERS[t][2]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==282 and len(y)==263 and x[:3]==[v,seed,bias]
        mode,ctx,count,handle,src,sp,old=x[3:10];palette=mode==3
        assert mode==d["mode"] and ctx==0x10000000+(m%4)*0x100000 and src==fc.ARG+16*(m%4) and sp==fc.SP
        assert count==(m if palette else fc.COUNTS[m])
        rawhandle=(0,1,2,0xffff,0x10000,0x1234,0x12345678,0xffffffff,0x80000000,0xabcd,0xfffe,0x123456789abcffff,0x100000000,0x100000001,0xabcdef0123456789,fc.MASK)[m]
        assert handle==((rawhandle&~255)|count if palette else rawhandle)
        mutex=ctx+0x1c0;cnt=ctx+fc.COUNTOFF[mode];arr=ctx+fc.DATAOFF[mode]
        dest=arr+count*(16 if palette else 2);start=ctx+(0x3146380 if palette else 0x30e6040);size=0x120 if palette else 0x4200;width=1 if palette else 2
        block=bytearray((seed*19+j*7)&255 for j in range(size))
        if not palette:block[cnt-start:cnt-start+2]=count.to_bytes(2,"little")
        assert fc.digest(block)==c["before_sha256"] and old==int.from_bytes(block[cnt-start:cnt-start+width],"little")
        assert bytes(x[10:266])==block[arr-start:arr-start+256]
        rgba=bytes((seed*31+j*13)&255 for j in range(16));assert bytes(x[266:282])==rgba
        if palette:
            block[dest-start:dest-start+16]=rgba;block[cnt-start]=2
        else:
            block[cnt-start:cnt-start+2]=(count+1).to_bytes(2,"little");block[dest-start:dest-start+2]=(handle&0xffff).to_bytes(2,"little")
        assert fc.digest(block)==c["after_sha256"]
        saved=(fc.span(sp-48,8)|fc.span(sp-32,32)) if palette else fc.span(sp-32,32)
        rd=saved|fc.span(bias+fc.SLOT,8);wr=saved|fc.span(cnt,width);ir=set();iw=set()
        if palette:ir=fc.span(src,16);iw=fc.span(dest,16)
        else:rd|=fc.span(cnt,2);wr|=fc.span(dest,2)
        plan=[(40,fc.LOCK),(72,fc.COPY),(108,fc.UNLOCK)] if palette else [(32,fc.LOCK),(84,fc.UNLOCK)]
        trace=[];events=[];offset=0
        for (off,t),rec in zip(plan,d["bindings"]):
            trace.extend(range(v+offset,v+off+4,4));offset=off+4
            h=d["helpers"][str(t)]
            for b in (rec,h["binding"]):
                rd|=fc.span(bias+b["slot_va"],8)
            trace.extend(range(rec["branch_va"],rec["branch_va"]+16,4));trace.append(t)
            trace.extend(range(h["binding"]["branch_va"],h["binding"]["branch_va"]+16,4));trace.append(h["import_va"])
            esp=sp if t==fc.UNLOCK else sp-(48 if palette else 32)
            events.append([t,dest if t==fc.COPY else mutex,src if t==fc.COPY else 0,16 if t==fc.COPY else 0,fc.STOP if t==fc.UNLOCK else bias+v+off+4,esp])
        assert c["trace"]==trace and c["events"]==events and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert c["import_reads"]==sorted(ir) and c["import_writes"]==sorted(iw)
        assert y==[2 if palette else count+1,len(rd),len(wr),len(ir),len(iw),len(events),0,*block[arr-start:arr-start+256]]
        gp=c["gp_in"].copy();assert len(gp)==31 and gp[0]==handle and gp[30]==fc.STOP and len(c["simd"])==32
        if palette:assert gp[1]==src
        gp[:19]=[0x6a00000000000000+seed*128+(len(events)-1)*32+j for j in range(19)];gp[0]=0
        assert c["gp_out"]==gp
        counts[mode]+=1
    assert counts=={0:64,1:64,2:64,3:64}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ah-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_locked_state.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_locked_state_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_locked_state_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_locked_state_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_locked_state_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_BGFX_context_state_mutation","exact_original_bx_mutex_helpers_and_PLT_chain","synthetic_initialized_context_BSS_pointer_and_single_owner_successful_mutex_boundary","bounded_palette_indices_0_to_15_and_disjoint_16_byte_copy" if d["mode"]==3 else "bounded_deferred_release_queue_count_0_to_63_and_16_bit_handle_append","exact_memory_access_and_guarded_register_state","no_real_mutex_internals_resource_release_GPU_or_context_lifetime"]
        callbacks=["pthread_mutex_lock:explicit_successful_uncontended_single_owner","pthread_mutex_unlock:explicit_successful_single_owner_release"]
        if d["mode"]==3:callbacks.append("memcpy:exact_bounded_disjoint_16_byte_copy")
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxLockedStateModel::SetPalette" if d["mode"]==3 else "BgfxLockedStateModel::EnqueueRelease",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==273 and len(union)==31128 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8736
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==274
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31120,new_roots_this_run=8,new_native_compiled_cases_this_run=256,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
