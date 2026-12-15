#!/usr/bin/env python3
"""Independent Frontier188am BGFX transform replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import bgfx_transform as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16913257535
EVIDENCE_SHA="4ab8360d3fc102f1c77af5c6c3592d7ef2d32b75d953d500661f09e968a64d08"
FIXTURES_SHA="dcc86cebde0d29278632ca82ded585a2043aa597e28d067b37abbc9fd742a39e"
VERDICT_SHA="fe33500da2483a6ba628a39675ba81065e40e7149a3145df41ba964851e2f8fe"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"bgfx_transform_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"bgfx_transform_fixtures.txt",FIXTURES_SHA)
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
        rec=d["binding"];helper=d["helper"];imp=helper["binding"]
        assert rec["kind"]=="defined_plt" and rec["target_va"]==fc.COPY and rec["symbol"]==fc.HELPERS[fc.COPY][0]
        assert helper["va"]==fc.COPY and fc.COPY in base and len(helper["words"])==1
        assert imp["kind"]=="import_plt" and imp["symbol"]=="memcpy" and helper["import_va"]==fc.HELPERS[fc.COPY][2]
    fixture_lines=["gt403-bgfx-transform-v1"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        mode,old,count,nonnull,size=x[2:7]
        assert x[:3]==[v,seed,d["mode"]] and (old,count,nonnull)==fc.CASES[m]
        assert 0<=old<=65535 and 0<=count<=8 and nonnull in (0,1)
        assert size==min(512,(65536-old)*64-32)
        assert len(x)==647+size and len(y)==135+size
        source=bytes((seed*31+j*13)&255 for j in range(512))
        dest=bytearray((seed*19+j*7)&255 for j in range(size))
        enc=bytearray((seed*11+j*5)&255 for j in range(128));enc[:8]=fc.FRAME.to_bytes(8,"little")
        assert bytes(x[7:519])==source and bytes(x[519:519+size])==dest and bytes(x[519+size:])==enc
        next_count=min(old+count,65535) if nonnull else old
        index=old if nonnull else 0
        n=(next_count-old)*64
        assert n<=size
        dest[:n]=source[:n];enc[0x54:0x58]=index.to_bytes(4,"little");enc[0x72:0x74]=count.to_bytes(2,"little")
        gp=c["gp_in"];assert len(gp)==31 and gp[30]==fc.STOP
        rawcount=(0xabcdef0123450000 if m&1 else 0)|count
        assert gp[:2]==[fc.ARG if nonnull else 0,rawcount] if mode else gp[:3]==[fc.OBJ,fc.ARG if nonnull else 0,rawcount]
        rd=set(range(fc.SP-32,fc.SP));wr=rd|set(range(fc.OBJ+0x54,fc.OBJ+0x58))|set(range(fc.OBJ+0x72,fc.OBJ+0x74))
        if mode:rd.update(range(bias+fc.SLOT,bias+fc.SLOT+8));rd.update(range(fc.CTX+0x3d8,fc.CTX+0x3e0))
        rec=d["binding"];h=d["helper"];imp=h["binding"];off=fc.CALLS[mode]
        addr=fc.FRAME+fc.COUNTER;target=fc.FRAME+fc.MATRIX+64*old
        ev=[];ir=set();iw=set()
        if nonnull:
            rd.update(range(fc.OBJ,fc.OBJ+8));rd.update(range(addr,addr+4));wr.update(range(addr,addr+4))
            for binding in (rec,imp):rd.update(range(bias+binding["slot_va"],bias+binding["slot_va"]+8))
            ir.update(range(fc.ARG,fc.ARG+n));iw.update(range(target,target+n))
            ev=[[target,fc.ARG,n,bias+v+off+4,fc.SP-32]]
            # The first exclusive store succeeds; the saturated branch
            # takes a different initial load, then the same store.
            shift=16*mode
            offsets=list(range(0,64+shift,4))
            pre=(92,96,100,104) if old==65535 else (64,68,72,76,80,84)
            post=(108,112,116,120) if old==65535 else (108,112,116,120,124,128,132)
            offsets.extend(o+shift for o in pre+post)
            offsets.extend(range(148+shift,off+4,4))
            trace=[v+o for o in offsets]+list(range(rec["branch_va"],rec["branch_va"]+16,4))+[fc.COPY]+list(range(imp["branch_va"],imp["branch_va"]+16,4))+[h["import_va"]]+[v+off+4]+list(range(v+off+12,v+fc.SIZES[mode],4))
            assert v+76+shift in trace or v+96+shift in trace
            assert trace.count(v+108+shift)==1 and v+136+shift not in trace
            counts["saturated" if old==65535 else "nonnull"]+=1
        else:
            trace=list(range(v,v+(36 if mode else 20),4))+list(range(v+off+8,v+fc.SIZES[mode],4))
            counts["null"]+=1
        assert c["trace"]==trace and c["events"]==ev and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert c["import_reads"]==sorted(ir) and c["import_writes"]==sorted(iw)
        assert y==[index,next_count,len(rd),len(wr),n,n,nonnull,*dest,*enc]
        assert len(c["gp_out"])==31 and c["gp_out"][0]==index and c["gp_out"][19:]==gp[19:]
        q=[str(((0x123456789abcdef0+j+seed)<<64)|((0xace00000+j)<<32)|(seed*0x12345+j)) for j in range(32)]
        assert c["simd"]==q
        if nonnull:
            expected=gp.copy();expected[:19]=[0x6a00000000000000+seed*128+j for j in range(19)];expected[0]=index
            assert c["gp_out"]==expected and c["nzcv"]==((m+7)%16)<<28
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={"null":24,"saturated":16,"nonnull":88}
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188am-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"bgfx_transform.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"bgfx_transform_evidence.json").read_bytes()==evidence
        assert (out/"bgfx_transform_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"bgfx_transform_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"bgfx_transform_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v];mode=d["mode"]
        domain=["actual_original_BGFX_setTransform","initialized_encoder_and_frame_with_bounded_saturating_counter","original_noncontended_LDAXR_STLXR_single_success_no_retry","null_source_or_exact_bounded_64_byte_matrix_copy","16_bit_count_truncation_and_encoder_state_update","exact_memory_access_and_guarded_register_state","no_concurrent_retry_GPU_or_resource_lifetime"]
        callbacks=["memcpy:explicit_bounded_disjoint_copy_including_zero_length"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="BgfxTransformModel::"+("EncoderSetTransform","SetTransform")[mode],native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==291 and len(union)==31146 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==9312
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==292
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31142,new_roots_this_run=4,new_native_compiled_cases_this_run=128,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
