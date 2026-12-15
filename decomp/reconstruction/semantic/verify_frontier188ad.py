#!/usr/bin/env python3
"""Independent Frontier188ad L_DroppingEffect base-copy replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import dropping_effect_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16908346009
EVIDENCE_SHA="5f5359e97ffb64c8ad4ff6f90e0f23e93e0a0e7d19fdf8f1b3eed9749a3d1445"
FIXTURES_SHA="5eea52edb63a9878ea8efa9db1b3dfd608c5f73f501b91f9bf613f0f96d99e0c"
VERDICT_SHA="3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"dropping_effect_copy_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"dropping_effect_copy_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"1 distinct roots, 32 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.INSPECT and report["rank_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==1 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==32 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(fc.ROOT,s) for s in range(32)]
    d=desc[fc.ROOT];assert d["root"]==fc.ROOT and d["name"]==current[fc.ROOT]["name"] and len(d["words"])==12
    assert d["parent"]==fc.PBASE and fc.PBASE in base and len(d["parent_words"])==98
    assert d["path"]==["_ZTI16L_DroppingEffect","_ZTI16L_ParticleEffect"]
    assert d["binding"]["kind"]=="defined_plt" and d["binding"]["target_va"]==fc.PBASE
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==520 and len(y)==262 and x[:3]==[v,seed,bias]
        n,dst,src,dp,bp=x[3:8];assert n==fc.COUNTS[m] and dst==fc.OBJ+16*(m%4) and src==fc.BUF+16*(m%4)
        assert dp==bias+d["derived"]["point"] and bp==bias+d["base"]["point"]
        assert c["vptr_events"]==[bp,dp]
        before=bytearray(x[8:264]);source=bytes(x[264:520]);assert int.from_bytes(source[16:24],"little")==dp and int.from_bytes(source[152:156],"little")==n
        before[16:24]=dp.to_bytes(8,"little");before[216:232]=(dst+0xc8).to_bytes(8,"little")*2
        copy_spans=[(0x10,8*n),(0x60,4*n),(0x88,12),(0xd8,8),(0x94,1),(0x98,8),(0xa0,1),(8,8),(0xa8,1),(0xac,12),(0xb8,1),(0xbc,8)]
        saved=fc.span(fc.SP-32,8)|fc.span(fc.SP-16,16);rd=saved.copy();wr=saved|fc.span(dst,8)|fc.span(dst+0xc8,16)
        for loc in (d["binding"]["slot_va"],d["derived"]["got"],d["base"]["got"]):rd|=fc.span(bias+loc,8)
        for off,size in copy_spans:
            before[16+off:16+off+size]=source[16+off:16+off+size];rd|=fc.span(src+off,size);wr|=fc.span(dst+off,size)
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert y==[dst,src,dp,0x60000000 if n else 0x80000000,len(rd),len(wr),*before]
        trace=[*range(v,v+20,4),*range(d["binding"]["branch_va"],d["binding"]["branch_va"]+16,4)]
        b=fc.PBASE
        trace.extend(range(b,b+52,4))
        if n>0:
            trace.extend((b+52,b+56))
            if n<4:trace.extend((b+60,b+64))
            else:
                trace.extend(range(b+68,b+184,4))
                trace.extend(list(range(b+184,b+224,4))*(n//4))
                trace.extend((b+224,b+228))
            trace.extend(list(range(b+232,b+284,4))*(n%4 if n>=4 else n))
        trace.extend(range(b+284,b+392,4));trace.extend(range(v+20,v+48,4))
        assert c["trace"]==trace
        assert len(c["gp_in"])==len(c["gp_out"])==31 and c["gp_in"][:2]==[dst,src] and c["gp_out"][:2]==[dst,src] and c["gp_out"][8]==dp and c["gp_in"][19:]==c["gp_out"][19:]
        q=c["simd_in"].copy();assert len(q)==32;q[0]="0"
        if n>=4:
            block=n//4-1;q[0]=str(int.from_bytes(source[112+16*block:128+16*block],"little"));q[1]=str(int.from_bytes(source[48+32*block:64+32*block],"little"))
        assert c["simd_out"]==q
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ad-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"dropping_effect_copy.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"dropping_effect_copy_evidence.json").read_bytes()==evidence
        assert (out/"dropping_effect_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"dropping_effect_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"dropping_effect_copy_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_L_DroppingEffect_copy_constructor","actual_original_L_ParticleEffect_base_copy","exact_zero_offset_RTTI_and_two_vptr_stores","disjoint_initialized_224_byte_storage_count_0_to_10","scalar_and_vector_copy_paths_exact_field_accesses","initialized_self_links_no_source_list_copy","no_resource_ownership_or_arbitrary_lifetime_claim"]
        callbacks=[]
        ledger[v]=dict(elf_va=f"{v:08x}",model="DroppingEffectCopyModel::CopyConstruct",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==255 and len(union)==31110 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8160
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==256
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31109,new_roots_this_run=1,new_native_compiled_cases_this_run=32,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
