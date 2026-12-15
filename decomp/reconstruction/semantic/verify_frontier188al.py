#!/usr/bin/env python3
"""Independent Frontier188al BGFX uniform/view replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_uniform_view as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16912737579
EVIDENCE_SHA="c0a8e6ceadcd994ee3b54d3457cc184c4d1ddeacd3e7c90d351844c670ba0fdb"
FIXTURES_SHA="ac0eda00d8362c8a66c4ed1aa6b082e807a3880cd7500ab52b9c63e70ea4a077"
VERDICT_SHA="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_uniform_view_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_uniform_view_fixtures.txt",FIXTURES_SHA)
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
        assert d["data_offset"]==fc.OFFSETS[mode]
        assert [x["target_va"] for x in d["bindings"]]==[t for _,t in fc.PLANS[mode]]
        assert set(d["helpers"])==set(str(t) for _,t in fc.PLANS[mode])
        for (_,t),rec in zip(fc.PLANS[mode],d["bindings"]):
            h=d["helpers"][str(t)]
            assert t in base and t not in roots and h["va"]==t and len(h["words"])==1
            assert rec["kind"]=="defined_plt" and rec["symbol"]==fc.HELPERS[t][0]
            assert h["binding"]["kind"]=="import_plt" and h["binding"]["symbol"]==fc.HELPERS[t][1] and h["import_va"]==fc.HELPERS[t][2]
        if mode==3:assert len(bytes.fromhex(d["literal"]))==32
        else:assert not d["literal"]
    fixture_lines=["gt403-bgfx-uniform-view-v1"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==1031 and len(y)==518 and x[:3]==[v,seed,d["mode"]]
        mode,idx,count,limit,out=x[2:7]
        ctx=0x10000000+(m%4)*0x100000;mutex=ctx+0x1c0
        src=fc.ARG;dst=fc.BUF
        data=bytes((seed*31+j*13)&255 for j in range(512));after=bytearray((seed*19+j*7)&255 for j in range(512))
        assert bytes(x[7:519])==data and bytes(x[519:])==after
        gp=c["gp_in"];assert len(gp)==31 and gp[30]==fc.STOP
        hi=0xabcdef0123450000 if m&1 else 0
        rd=set();wr=set();ir=set();iw=set();ev=[];pc=[];value=0
        def add(*parts):
            for part in parts:pc.extend(part)
        if mode<2:
            assert (idx,count,limit,out)==((m*7)%32,fc.LENGTHS[m],0,1)
            assert gp[:4]==[ctx,hi|idx,src,(0xaabbccdd00000000 if m&2 else 0)|count]
            rd.update(range(ctx+d["data_offset"]+8*idx,ctx+d["data_offset"]+8*idx+8))
            after[:count]=data[:count];ev=[[fc.COPY,dst,src,count,fc.STOP,fc.SP]]
            add(range(0,36,4));counts[(mode,)]+=1
        elif mode==2:
            assert (idx,count,limit,out)==fc.SHADER[m]
            assert gp[:3]==[hi|idx,dst if out else 0,(0x12340000 if m&2 else 0)|limit]
            rd.update(range(bias+fc.SLOT,bias+fc.SLOT+8));rd.update(range(fc.SP-48,fc.SP));wr.update(range(fc.SP-48,fc.SP))
            ev=[[fc.LOCK,mutex,0,0,bias+v+48,fc.SP-48]]
            add(range(0,60,4))
            if idx==0xffff:
                add([60,64]);counts[(mode,"sentinel")]+=1
            else:
                value=count;at=ctx+d["data_offset"]+40*idx
                rd.update(range(at+32,at+34));add([68])
                if out:
                    n=2*min(count,limit);rd.update(range(at,at+8));after[:n]=data[:n]
                    ev.append([fc.COPY,dst,src,n,bias+v+132,fc.SP-48])
                    add(range(72,136,4));counts[(mode,"copy")]+=1
                else:
                    add(range(136,156,4));counts[(mode,"count")]+=1
                add([156])
            add(range(160,188,4));ev.append([fc.UNLOCK,mutex,0,0,bias+v+168,fc.SP-48])
        else:
            assert (idx,count,out)==fc.VIEWS[m] and limit==0
            assert gp[:3]==[hi|idx,(0x23450000 if m&2 else 0)|count,src if out else 0]
            assert 0<=idx<=256
            rd.update(range(bias+fc.SLOT,bias+fc.SLOT+8));dst=ctx+d["data_offset"];n=min(count,256-idx)
            add(range(0,40,4))
            if out:
                after[2*idx:2*(idx+n)]=data[:2*n];ev=[[fc.COPY,dst+2*idx,src,2*n,fc.STOP,fc.SP]]
                add(range(40,76,4));counts[(mode,"copy")]+=1
            else:
                after[2*idx:2*(idx+n)]=b"".join(k.to_bytes(2,"little") for k in range(idx,idx+n));wr.update(range(dst+2*idx,dst+2*(idx+n)))
                add([76])
                if n==0:counts[(mode,"zero")]+=1
                elif n<16:
                    counts[(mode,"scalar")]+=1;add([80,84,88,92,276,280])
                    add(*(range(284,312,4) for _ in range(n)))
                else:
                    counts[(mode,"vector")]+=1;add([80,84],range(96,200,4))
                    rd.update(range(bias+fc.LITERAL,bias+fc.LITERAL+32))
                    add(*(range(200,268,4) for _ in range(n//16)));add([268,272])
                    if n%16:
                        add([276,280]);add(*(range(284,312,4) for _ in range(n%16)))
                add([312])
        for t,dest,source,n,lr,sp in ev:
            if t==fc.COPY:
                assert dest+n<=source or source+n<=dest
                ir.update(range(source,source+n));iw.update(range(dest,dest+n))
        binding={off:(rec,t) for (off,t),rec in zip(fc.PLANS[mode],d["bindings"])}
        trace=[];targets=[]
        for off in pc:
            trace.append(v+off)
            if off not in binding:continue
            rec,t=binding[off];h=d["helpers"][str(t)];targets.append(t)
            for record in (rec,h["binding"]):rd.update(range(bias+record["slot_va"],bias+record["slot_va"]+8))
            trace.extend(range(rec["branch_va"],rec["branch_va"]+16,4));trace.append(t)
            trace.extend(range(h["binding"]["branch_va"],h["binding"]["branch_va"]+16,4));trace.append(h["import_va"])
        assert targets==[e[0] for e in ev]
        assert c["trace"]==trace and c["events"]==ev and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert c["import_reads"]==sorted(ir) and c["import_writes"]==sorted(iw)
        assert y==[value,len(rd),len(wr),len(ir),len(iw),len(ev),*after]
        assert len(c["gp_out"])==31 and c["gp_out"][19:]==gp[19:]
        assert len(c["simd_in"])==len(c["simd_out"])==32 and c["simd_in"][8:16]==c["simd_out"][8:16]
        if ev:
            last=len(ev)-1;wanted=gp.copy()
            wanted[:19]=[0x6a00000000000000+seed*128+last*32+j for j in range(19)]
            wanted[0]=value if mode==2 else ev[-1][1]
            assert c["gp_out"]==wanted and c["simd_in"]==c["simd_out"] and c["nzcv"]==((m+7+last)%16)<<28
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={(0,):32,(1,):32,(2,"sentinel"):8,(2,"copy"):44,(2,"count"):12,(3,"copy"):16,(3,"zero"):8,(3,"scalar"):16,(3,"vector"):24}
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188al-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_uniform_view.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_uniform_view_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_uniform_view_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_uniform_view_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_uniform_view_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v];mode=d["mode"]
        domain=["actual_original_BGFX_uniform_or_view_operations","exact_original_bx_memCopy_and_mutex_helpers_as_applicable","initialized_bounded_disjoint_buffers_and_context","16_bit_handle_and_32_bit_count_truncation","uniform_copy_length_0_to_128" if mode<2 else "shader_uniform_count_sentinel_null_output_bounded_copy" if mode==2 else "view_order_clamp_to_256_explicit_copy_or_scalar_SIMD_identity","exact_memory_access_and_guarded_register_state","no_GPU_resource_lifetime_or_concurrent_mutation"]
        callbacks=["memcpy:explicit_bounded_disjoint_copy_including_zero_length"]
        if mode==2:callbacks.extend(["pthread_mutex_lock:explicit_successful_uncontended_single_owner","pthread_mutex_unlock:explicit_successful_single_owner_release"])
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxUniformViewModel::"+("UpdateUniformVK","UpdateUniformGL","GetShaderUniforms","SetViewOrder")[mode],native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==287 and len(union)==31142 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==9184
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==288
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31136,new_roots_this_run=6,new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
