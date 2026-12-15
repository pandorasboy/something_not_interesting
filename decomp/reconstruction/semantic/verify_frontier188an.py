#!/usr/bin/env python3
"""Independent Frontier188an BGFX statistics and debug-text replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_stats_text as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16913818092
EVIDENCE_SHA="43b8a642839cd12b3e33a109edb5316fd832a840bda4b883a66ce5a575840c02"
FIXTURES_SHA="6dde5c554658774a9b42a5e585d3d3077d026eacef88c9a4ea8390ae92436656"
VERDICT_SHA="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_stats_text_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_stats_text_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"4 distinct roots, 128 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==4 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==128 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        mode=d["mode"]
        assert d["root"]==v and d["name"]==current[v]["name"] and v in fc.ROOTSETS[mode] and len(d["words"])==fc.SIZES[mode]//4
        assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        assert d["data_offset"]==fc.OFFSETS[mode] and [b["target_va"] for b in d["bindings"]]==[fc.LOCK,fc.UNLOCK]
        assert set(d["helpers"])==set(map(str,(fc.LOCK,fc.UNLOCK)))
        for t,rec in zip((fc.LOCK,fc.UNLOCK),d["bindings"]):
            helper=d["helpers"][str(t)]
            assert t in base and helper["va"]==t and len(helper["words"])==1
            assert rec["kind"]=="defined_plt" and rec["symbol"]==fc.HELPERS[t][0]
            assert helper["binding"]["kind"]=="import_plt" and helper["binding"]["symbol"]==fc.HELPERS[t][1] and helper["import_va"]==fc.HELPERS[t][2]
    fixture_lines=["gt403-bgfx-stats-text-v1"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==1054 and len(y)==516 and x[:3]==[v,seed,d["mode"]]
        mode,ctx,render,W,H,X,Y,w,h,pitch=x[2:12]
        assert (W,H,X,Y,w,h)==fc.CASES[m] and pitch==128
        assert ctx==0x10000000+(m%4)*0x100000 and render==0x18000000+(m%4)*0x100000
        vals=x[12:30];source=bytes(x[30:542]);before=bytes(x[542:]);after=bytearray(before)
        assert source==bytes((seed*31+j*13)&255 for j in range(512)) and before==bytes((seed*19+j*7)&255 for j in range(512))
        expect_vals=[(0xfedcba9876543210+seed*0x102030405+j*0x12131415)% (1<<(8*sw)) for j,(_,sw,_,_) in enumerate(fc.FIELDS)]
        expect_vals[2:4]=[W,H];assert vals==expect_vals
        txt=fc.OBJ;dst=render+0x17e1528 if mode==0 else fc.BUF
        frame=32 if mode==0 else 80
        saved=set(range(fc.SP-frame,fc.SP-frame+8))|set(range(fc.SP-frame+16,fc.SP))
        rd=set(saved);wr=set(saved)
        def read(at,n):rd.update(range(at,at+n))
        def write(at,n):wr.update(range(at,at+n))
        read(bias+fc.SLOT,8);read(ctx+0x2fe6048,8);read(render+0x17e1520,8)
        offsets=[]
        if mode==0:
            # Independent field transfer specification, in original record order.
            pairs=[(render+0x17ba76c,4,0xb0,2),(render+0x17ba770,4,0xb2,2),(txt+12,2,0xb4,2),(txt+14,2,0xb6,2),(ctx+0x3d0,8,0xd0,8)]
            pairs += [(ctx+o,2,0x58+2*j,2) for j,o in enumerate([0x30ea288,0x30ee2c8,0x30ff3e4,0x30f22cc,0x30ffdec,0x30fabdc,0x30fa3d8,0x30fb3e0,0x30ff5e8,0x30f63d4,0x30f62d0])]
            pairs += [(ctx+0x3146518,8,0x70,8),(ctx+0x3146510,8,0x78,8)]
            for value,(a0,sw,o,dw) in zip(vals,pairs):
                read(a0,sw);write(dst+o,dw)
                after[o:o+dw]=value.to_bytes(sw,"little")[:dw]
            offsets=list(range(0,500,4));counts["stats"]+=1
        else:
            offsets=list(range(0,108,4));read(txt+12,2)
            cw=ch=0
            if X<W:
                offsets+=list(range(108,124,4));read(txt+14,2)
                if Y<H:
                    cw=min(w,W-X);ch=min(h,H-Y);offsets+=list(range(124,156,4))
                    if ch:offsets += [156,160]
            if cw and ch:
                offsets+=list(range(164,256,4));read(txt,8)
                for row in range(ch):
                    so=row*pitch;do=2*((Y+row)*W+X)
                    read(fc.ARG+so,2*cw);write(dst+do,2*cw)
                    # Pairwise transposition, not instruction emulation.
                    after[do:do+2*cw:2]=source[so+1:so+2*cw:2]
                    after[do+1:do+2*cw:2]=source[so:so+2*cw:2]
                    offsets += [336,340,344,348]
                    vector,remainder=divmod(cw,32)
                    if vector:
                        offsets+=list(range(352,404,4))+[256,260]+list(range(264,320,4))*vector+[320,324,328]
                        if remainder:offsets.append(332)
                    else:offsets.append(404)
                    if remainder:offsets += [408,412]+list(range(416,456,4))*remainder
                    offsets+=list(range(456,480,4))
                counts["vector" if cw>=32 else "scalar"]+=1
            else:counts["empty"]+=1
            offsets+=list(range(480,508,4))
        events=[[fc.LOCK,ctx+0x1c0,bias+v+fc.CALLS[mode][0]+4,fc.SP-frame],[fc.UNLOCK,ctx+0x1c0,fc.STOP if mode else bias+v+484,fc.SP if mode else fc.SP-frame]]
        binding=dict(zip(fc.CALLS[mode],zip(d["bindings"],(fc.LOCK,fc.UNLOCK))))
        trace=[];targets=[]
        for o in offsets:
            trace.append(v+o)
            if o in binding:
                rec,t=binding[o];helper=d["helpers"][str(t)];imp=helper["binding"];targets.append(t)
                read(bias+rec["slot_va"],8);read(bias+imp["slot_va"],8)
                trace.extend(range(rec["branch_va"],rec["branch_va"]+16,4));trace.append(t)
                trace.extend(range(imp["branch_va"],imp["branch_va"]+16,4));trace.append(helper["import_va"])
        assert targets==[fc.LOCK,fc.UNLOCK] and c["trace"]==trace and c["events"]==events
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        value=0 if mode else dst
        assert y==[value,len(rd),len(wr),2,*after]
        gp=c["gp_in"];assert len(gp)==31 and gp[30]==fc.STOP
        if mode:
            hi=0xabcdef0123450000 if m&1 else 0
            assert gp[:6]==[hi|X,hi|Y,hi|w,hi|h,fc.ARG,hi|pitch]
        expected=gp.copy();expected[:19]=[0x6a00000000000000+seed*128+32+j for j in range(19)];expected[0]=value
        assert c["gp_out"]==expected
        q=[str(((0x123456789abcdef0+j+seed)<<64)|((0xace00000+j)<<32)|(seed*0x12345+j)) for j in range(32)]
        assert c["simd_in"]==q and c["simd_out"][6:]==q[6:]
        if not mode or cw<32 or not ch:assert c["simd_out"]==q
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={"stats":64,"empty":16,"scalar":20,"vector":28},counts
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188an-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_stats_text.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_stats_text_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_stats_text_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_stats_text_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_stats_text_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v];mode=d["mode"]
        domain=["actual_original_BGFX_statistics_or_debug_text_image","initialized_sparse_context_renderer_and_text_state","original_mutex_helpers_successful_single_owner_boundary","18_field_statistics_copy_with_16_bit_truncation" if mode==0 else "clipped_disjoint_text_image_scalar_SIMD_pair_transposition","exact_memory_access_and_guarded_register_state","no_GPU_mutex_contention_or_overlapping_image_contract"]
        callbacks=["pthread_mutex_lock:explicit_successful_uncontended_single_owner","pthread_mutex_unlock:explicit_successful_single_owner_release"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxStatsTextModel::"+("GetStats","DbgTextImage")[mode],native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==295 and len(union)==31150 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==9440
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==296
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31146,new_roots_this_run=4,new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
