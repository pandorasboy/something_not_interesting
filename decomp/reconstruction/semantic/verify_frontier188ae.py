#!/usr/bin/env python3
"""Independent Frontier188ae exact character range copy and FileInstance cleanup ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import range_copy_cleanup as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16907608451
EVIDENCE_SHA="ee85bf615ee1f97eaec96547c8b80eb31a85bf1067b02e2cddb927dbec11b982"
FIXTURES_SHA="31e79ace6b1a85468d248b91f3ae564e68ceed7fb2be94ded87cf2538b8df77f"
VERDICT_SHA="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"range_copy_cleanup_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"range_copy_cleanup_fixtures.txt",FIXTURES_SHA)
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
        assert d["root"]==v and d["name"]==current[v]["name"] and d["mode"]==int(v in fc.CLEANROOTS)
        bodies={b["va"]:b for b in d["bodies"]};bindings={b["branch_va"]:b for b in d["bindings"]};calls=dict(d["calls"])
        if d["mode"]:
            assert set(bodies)=={v,fc.ARRAY_DELETE,fc.DELETE}
            expected={v:{24:fc.ARRAY_DELETE},fc.ARRAY_DELETE:{0:fc.DELETE},fc.DELETE:{0:"free"}}
        else:
            assert set(bodies)=={v,fc.M_COPY,fc.ASSIGN,fc.COPY}
            expected={v:{44:fc.M_COPY},fc.M_COPY:{40:fc.ASSIGN,60:fc.COPY},fc.ASSIGN:{},fc.COPY:{44:"memcpy"}}
        assert set(bodies)-{v}<=base and not (set(bodies)-{v})&roots
        for t,b in bodies.items():
            assert b["name"]==current[t]["name"] and b["size"]==int(current[t]["symbol_extent_bytes"])==4*len(b["words"])
            assert {int(k):x for k,x in b["edges"].items()}==expected[t]
            for off,target in expected[t].items():
                rec=bindings[calls[t+off]]
                assert (rec["target_va"]==target and rec["kind"]=="defined_plt") if isinstance(target,int) else (rec["kind"]=="import_plt" and rec["symbol"]==target)
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2;mode=d["mode"]
        assert len(x)==327 and len(y)==166 and x[:3]==[v,seed,bias]
        n,dst,src,owned=x[3:7];assert dst==fc.OBJ+16*(m%4) and src==fc.BUF+16*(m%4)
        assert n==(0 if mode else fc.COUNTS[m]) and owned==(fc.ARG+16*(m%4) if mode and m%2 else 0)
        before=bytearray(x[7:167]);source=bytes(x[167:327])
        bindings={b["branch_va"]:b for b in d["bindings"]};calls=dict(d["calls"])
        trace=[];sr=set();used=set()
        def tr(t,lo,hi):trace.extend(range(t+lo,t+hi+4,4))
        def plt(t,off):
            rec=bindings[calls[t+off]];tr(rec["branch_va"],0,12);used.update(fc.span(bias+rec["slot_va"],8))
        if mode:
            assert int.from_bytes(before[16:24],"little")==owned
            before[16:28]=bytes(12)
            rd=fc.span(dst,8);wr=fc.span(dst+8,4)|(fc.span(dst,8) if owned else set());ir=set();iw=set()
            events=[[1,owned,0,0]] if owned else []
            entries=[v,fc.ARRAY_DELETE,fc.DELETE] if owned else [v]
            sr=fc.span(fc.SP-32,8)|fc.span(fc.SP-16,16)
            tr(v,0,20)
            if owned:
                tr(v,24,24);plt(v,24);tr(fc.ARRAY_DELETE,0,0);plt(fc.ARRAY_DELETE,0);tr(fc.DELETE,0,0);plt(fc.DELETE,0);tr(v,28,28)
            tr(v,32,44)
            counts[("cleanup",bool(owned))]+=1
        else:
            before[16:16+n]=source[16:16+n]
            rd=fc.span(src,1) if n==1 else set();wr=fc.span(dst,1) if n==1 else set()
            ir=fc.span(src,n) if n!=1 else set();iw=fc.span(dst,n) if n!=1 else set()
            events=[] if n==1 else [[0,dst,src,n]]
            entries=[v,fc.M_COPY,fc.ASSIGN if n==1 else fc.COPY]
            for k in (1,2):
                frame=fc.SP-48*k;sr|=fc.span(frame,16)|fc.span(frame+24,24)
            tr(v,0,44);plt(v,44);tr(fc.M_COPY,0,28)
            if n==1:
                sr|=fc.span(fc.SP-112,16);tr(fc.M_COPY,32,40);plt(fc.M_COPY,40);tr(fc.ASSIGN,0,32);tr(fc.M_COPY,44,44)
            else:
                frame=fc.SP-144;sr|=fc.span(frame,16)|fc.span(frame+24,24)
                tr(fc.M_COPY,48,60);plt(fc.M_COPY,60);tr(fc.COPY,0,44);plt(fc.COPY,44);tr(fc.COPY,48,56)
            tr(fc.M_COPY,64,68);tr(v,48,52)
            counts[("copy",0 if n==0 else 1 if n==1 else 2)]+=1
        assert c["trace"]==trace and c["entries"]==entries and c["events"]==events
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr) and c["import_reads"]==sorted(ir) and c["import_writes"]==sorted(iw)
        assert c["slot_reads"]==sorted(used) and c["stack_reads"]==c["stack_writes"]==sorted(sr)
        assert y==[len(rd),len(wr),len(ir),len(iw),len(events),0,*before]
        assert len(c["gp_in"])==len(c["gp_out"])==31 and c["gp_in"][19:]==c["gp_out"][19:] and c["gp_in"][30]==fc.STOP
        assert c["gp_in"][0]==dst and (mode or c["gp_in"][1:3]==[src,src+n]) and len(c["simd"])==32
    assert counts=={("cleanup",False):32,("cleanup",True):32,("copy",0):8,("copy",1):8,("copy",2):48}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ae-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"range_copy_cleanup.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"range_copy_cleanup_evidence.json").read_bytes()==evidence
        assert (out/"range_copy_cleanup_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"range_copy_cleanup_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"range_copy_cleanup_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        if d["mode"]:
            domain=["actual_original_FileInstance_cleanup","exact_array_delete_and_delete_forwarding_closure","null_or_single_live_owned_synthetic_allocation","normally_returning_tracked_free_boundary","exact_pointer_and_size_reset_and_memory_guards","no_actual_allocator_implementation_or_arbitrary_lifetime"]
            callbacks=["free:tracked_single_owned_allocation_release_no_allocator_execution"]
            model="FileInstanceCleanupModel::Reset"
        else:
            domain=["actual_original_char_range_copy","actual_M_copy_and_char_traits_helpers","disjoint_initialized_ranges_length_0_to_64","exact_scalar_or_bounded_memcpy_path","exact_trace_and_memory_access_sets","no_full_string_lifetime"]
            callbacks=["memcpy:exact_bounded_disjoint_byte_copy"]
            model="StringRangeCopyModel::Copy"
        ledger[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==259 and len(union)==31114 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8288
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==260
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31110,new_roots_this_run=4,new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
