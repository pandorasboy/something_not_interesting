#!/usr/bin/env python3
"""Independent Frontier188ak BGFX locked query replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_locked_query as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16911429049
EVIDENCE_SHA="9a4111f797c0d24e4624e95a88d8b85eadde03776f0024ea04d85d66d21a0ab5"
FIXTURES_SHA="df0b12701bd1a8bf6fdbd05b229d95eb987aa3612ae90746bd39d4f9dcbd1ef5"
VERDICT_SHA="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_locked_query_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_locked_query_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"6 distinct roots, 192 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==6 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==192 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        mode=d["mode"]
        assert d["root"]==v and d["name"]==current[v]["name"] and v in fc.ROOTSETS[mode] and len(d["words"])==fc.SIZES[mode]//4
        assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        assert d["data_offset"]==fc.OFFSETS[mode]
        assert [x["target_va"] for x in d["bindings"]]==[fc.LOCK,fc.UNLOCK]
        assert set(d["helpers"])==set(map(str,(fc.LOCK,fc.UNLOCK)))
        for t,rec in zip((fc.LOCK,fc.UNLOCK),d["bindings"]):
            h=d["helpers"][str(t)]
            assert t in base and t not in roots and h["va"]==t and len(h["words"])==1
            assert rec["kind"]=="defined_plt" and rec["symbol"]==fc.HELPERS[t][0]
            assert h["binding"]["kind"]=="import_plt" and h["binding"]["symbol"]==fc.HELPERS[t][1] and h["import_va"]==fc.HELPERS[t][2]
    fixture_lines=["gt403-bgfx-locked-query-v1"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==81 and len(y)==36 and x[:3]==[v,seed,d["mode"]]
        mode,handle,selector,framebuf,query,outptr,ptr=x[2:9];index=handle&65535
        assert index==(m*7)%32 and handle==index|(0xabcdef0123450000 if m&1 else 0)
        assert selector==(0,1,7,8,9,255,0x100,0x107)[m%8]|(0x12340000 if m&2 else 0)
        assert framebuf==bool(m&4) and query==(0,0x80000000,1,0xffffffff,0x7fffffff,17,0,0x80000001)[m%8]
        assert outptr==(fc.ARG if m&8 else 0) and ptr==(0x50000000+seed*0x1000 if m&2 else 0)
        ctx=0x10000000+(m%4)*0x100000;mutex=ctx+0x1c0
        record=bytearray((seed*31+j*13)&255 for j in range(40))
        out=bytearray((seed*19+j*7)&255 for j in range(32))
        assert bytes(x[49:])==out
        frame=32 if mode==0 else 48
        saved=set(range(fc.SP-32,fc.SP))
        if mode!=0:saved.update(range(fc.SP-48,fc.SP-40))
        rd=saved|set(range(bias+fc.SLOT,bias+fc.SLOT+8));wr=set(saved)
        at=ctx+fc.OFFSETS[mode]+(40*index if mode!=2 else 0)
        if mode==0:
            record[:8]=ptr.to_bytes(8,"little");rd.update(range(at,at+8));value=ptr
            offsets=list(range(36,64,4));counts[(mode,bool(ptr))]+=1
        elif mode==1:
            record[16]=framebuf;rd.add(at+16);offsets=list(range(44,68,4))
            if framebuf:value=0xffff;offsets.extend([68,72])
            else:
                j=2*min(selector&255,8);rd.update(range(at+j,at+j+2));value=int.from_bytes(record[j:j+2],"little");offsets.extend(range(76,116,4))
            offsets.extend([116,120]);counts[(mode,framebuf)]+=1
        else:
            render=0x18000000+(m%4)*0x10000;qa=render+0xb300+4*index
            rd.update(range(at,at+8));rd.update(range(qa,qa+4));offsets=list(range(44,72,4))
            if query==0:value=0;offsets.extend([92,96])
            else:
                offsets.extend([72,76,80])
                if query==0x80000000:value=2;offsets.extend([84,88])
                else:
                    value=1;offsets.append(100)
                    if outptr:
                        offsets.append(104);out[16:20]=query.to_bytes(4,"little");wr.update(range(fc.ARG,fc.ARG+4))
                    offsets.append(108)
            offsets.extend([112,116]);counts[(mode,value)]+=1
        assert bytes(x[9:49])==record
        trace=list(range(v,v+fc.CALLS[mode][0]+4,4));events=[]
        for k,t in enumerate((fc.LOCK,fc.UNLOCK)):
            rec=d["bindings"][k];h=d["helpers"][str(t)]
            if k:trace.extend(v+off for off in offsets)
            for b in (rec,h["binding"]):rd.update(range(bias+b["slot_va"],bias+b["slot_va"]+8))
            trace.extend(range(rec["branch_va"],rec["branch_va"]+16,4));trace.append(t)
            trace.extend(range(h["binding"]["branch_va"],h["binding"]["branch_va"]+16,4));trace.append(h["import_va"])
            events.append([t,mutex,bias+v+fc.CALLS[mode][k]+4,fc.SP-frame])
        trace.extend(range(v+fc.CALLS[mode][1]+4,v+fc.SIZES[mode],4))
        assert c["trace"]==trace and c["events"]==events and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert y==[value,len(rd),len(wr),2,*out]
        gp=c["gp_in"].copy();assert len(gp)==31 and gp[0]==handle and gp[30]==fc.STOP
        if mode==1:assert gp[1]==selector
        if mode==2:assert gp[1]==outptr
        gp[:19]=[0x6a00000000000000+seed*128+32+j for j in range(19)];gp[0]=value
        assert c["gp_out"]==gp and len(c["simd"])==32
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={(0,False):32,(0,True):32,(1,0):32,(1,1):32,(2,0):16,(2,1):40,(2,2):8}
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ak-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_locked_query.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_locked_query_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_locked_query_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_locked_query_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_locked_query_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v];mode=d["mode"]
        domain=["actual_original_BGFX_locked_context_query","exact_original_bx_mutex_helpers_and_PLT_chain","synthetic_initialized_context_BSS_pointer_and_successful_single_owner_mutex","bounded_handles_0_to_31_and_exact_argument_truncation","direct_access_pointer_lookup" if mode==0 else "framebuffer_flag_and_attachment_clamp" if mode==1 else "occlusion_query_zero_pending_and_result_with_optional_output","exact_memory_access_and_guarded_register_state","no_real_mutex_internals_GPU_or_context_lifetime"]
        callbacks=["pthread_mutex_lock:explicit_successful_uncontended_single_owner","pthread_mutex_unlock:explicit_successful_single_owner_release"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxLockedQueryModel::"+("GetDirectAccessPtr","GetTexture","GetResult")[mode],native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==281 and len(union)==31136 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8992
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==282
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31130,new_roots_this_run=6,new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
