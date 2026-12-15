#!/usr/bin/env python3
"""Independent Frontier188ab view transform replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_view_transform as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16907251568
EVIDENCE_SHA="e74c0ef7608db354f7f16e94accc84d34b10c519f619e1db6b304c9be8e3a552"
FIXTURES_SHA="a45f54cfda09fd9ea2c6b4c59821380112d559b9d6da929b5e619bce53b2d0d7"
VERDICT_SHA="72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_view_transform_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_view_transform_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"2 distinct roots, 64 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==2 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==64 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and len(d["words"])==50
        assert d["context"]["slot"]==fc.SLOT and d["context"]["section"]==".bss" and d["context"]["initial"]=="zero_fill" and d["context"]["synthetic_pointer"]
        assert [x["target_va"] for x in d["bindings"]]==[fc.COPY,fc.SET]
        assert set(d["helpers"])=={str(fc.COPY),str(fc.SET)}
        for t,imp in ((fc.COPY,"memcpy"),(fc.SET,"memset")):
            h=d["helpers"][str(t)]
            assert h["va"]==t and len(h["words"])==1 and h["binding"]["kind"]=="import_plt" and h["binding"]["symbol"]==imp and h["import_va"]==fc.IMPORTS[t]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert len(x)==346 and len(y)==216 and x[:3]==[v,seed,bias]
        raw,ctx,x0,x1,x2,sp,flags=x[3:10];m=seed//2;view=raw&0xffff
        assert x0==raw and view==(0,1,7,255)[m//4] and ctx==0x10000000+(m//4)*0x100000 and sp==fc.SP and flags==m<<28
        assert [bool(x1),bool(x2)]==[bool(m&1),bool(m&2)]
        if x1:assert x1==fc.BUF+16*(m%4)
        if x2:assert x2==fc.ARG+16*(m%4)
        dst=ctx+fc.OFFSET+view*fc.STRIDE
        before=bytearray(x[10:218]);srcs=[bytes(x[218:282]),bytes(x[282:346])]
        identity=bytes.fromhex("0000803f"+"00000000"*4+"0000803f"+"00000000"*4+"0000803f"+"00000000"*4+"0000803f")
        assert len(identity)==64
        stack=fc.span(sp-48,8)|fc.span(sp-32,32)
        rd=stack|fc.span(bias+fc.SLOT,8);wr=set(stack);ir=set();iw=fc.span(dst,128)
        trace=[];events=[]
        def root(offsets):trace.extend(v+off for off in offsets)
        root(range(0,60,4))
        for k,arg in enumerate((x1,x2)):
            if k:root(range(100,128,4))
            off=(64 if arg else 76) if k==0 else (148 if arg else 160)
            root(range((60 if arg else 72) if k==0 else (128 if arg else 152),off+4,4))
            t=fc.COPY if arg else fc.SET;binding=d["bindings"][0 if arg else 1];h=d["helpers"][str(t)]
            for rec in (binding,h["binding"]):rd|=fc.span(bias+rec["slot_va"],8)
            trace.extend(range(binding["branch_va"],binding["branch_va"]+16,4));trace.append(t)
            trace.extend(range(h["binding"]["branch_va"],h["binding"]["branch_va"]+16,4));trace.append(h["import_va"])
            dest=dst+64*k
            events.append([t,dest,arg,64,fc.STOP if k==1 and arg else bias+v+off+4,sp if k==1 and arg else sp-48])
            before[16+64*k:16+64*(k+1)]=srcs[k] if arg else identity
            if arg:ir|=fc.span(arg,64)
            else:
                for diag in (0,20,40,60):wr|=fc.span(dest+diag,4)
            if not k:root([68] if arg else range(80,100,4))
            elif not arg:root(range(164,200,4))
        assert c["trace"]==trace and c["events"]==events
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr) and c["import_reads"]==sorted(ir) and c["import_writes"]==sorted(iw)
        assert y==[dst,dst+64,x2,64,len(rd),len(wr),len(ir),len(iw),*before]
        gp=c["gp_in"].copy();assert len(gp)==31 and gp[:3]==[raw,x1,x2] and gp[30]==fc.STOP and len(c["simd"])==32
        h=d["helpers"][str(fc.COPY if x2 else fc.SET)]
        gp[0:3]=[dst+64,x2,64];gp[8]=ctx+view*fc.STRIDE if x2 else 0x3f800000;gp[9]=fc.OFFSET+64
        gp[16]=bias+h["binding"]["slot_va"];gp[17]=bias+h["import_va"]
        assert c["gp_out"]==gp
        counts[(bool(x1),bool(x2))]+=1
    assert counts=={(False,False):16,(False,True):16,(True,False):16,(True,True):16}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ab-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_view_transform.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_view_transform_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_view_transform_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_view_transform_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_view_transform_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_BGFX_view_transform","bounded_sparse_initialized_context_view_indices_0_1_7_255","two_disjoint_64_byte_matrices_or_null","exact_identity_matrix_for_null","actual_bx_helpers_and_PLT_chain","exact_register_trace_access_sets_and_guards","no_original_libc_GPU_or_context_lifetime"]
        callbacks=["memcpy:exact_bounded_disjoint_64_byte_copy","memset:exact_bounded_64_byte_zero_fill"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxViewTransformModel::Set",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==254 and len(union)==31109 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8128
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==255
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31107,new_roots_this_run=2,new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
