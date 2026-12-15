#!/usr/bin/env python3
"""Independent Frontier188p scalar/vector, facade/AsyncResult and empty byte copy replay."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import pair_byte_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16894486626
EVIDENCE_SHA="ca36edf2a7ed0835c57a03c91fc2a92afc20917706fec280d979d55978c91459"
FIXTURES_SHA="69d54020cb660f0889409626b76cade1cb3bc280c5b2dce3ca439c553fe31c11"
VERDICT_SHA="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"copies"
    evidence=pinned(folder/"pair_byte_copy_evidence.json",EVIDENCE_SHA);fixtures=pinned(folder/"pair_byte_copy_fixtures.txt",FIXTURES_SHA);verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"6 distinct roots, 192 native/compiled comparisons passed\n"
    report=json.loads(evidence);roots={r["va"] for r in report["models"]}
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert roots==fc.ROOTS and len(report["models"])==6 and roots<=defined-base-set(prior) and roots<=set(symbols) and not roots&fc.baseline.EXCLUDED and not report["rejected"] and not report["closure_only"]
    assert all(r["native_cases"]==32 and r["name"]==current[r["va"]]["name"] for r in report["models"])
    bodies={r["va"]:r for r in report["bodies"]};assert len(bodies)==len(report["bodies"])==57 and set(bodies)==set(fc.SPEC) and set(bodies)-roots<=base|set(prior)
    assert len(report["cases"])==192 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert all(tuple(e["target_va"] for e in bodies[v]["edges"])==tuple(t for _,t in fc.SPEC[v]) for v in bodies)
    assert all({e["offset"] for e in bodies[v]["inactive"]}==fc.SKIP.get(v,set()) for v in bodies)
    assert sum(c["trace"].count(fc.CAS) for c in report["cases"])==64
    assert report["rtti_path"]==["_ZTIN11ubiservices11AsyncResultIPvEE","_ZTIN11ubiservices15AsyncResultBaseE"]
    points={int(v):p for v,p in report["points"].items()}
    assert set(points)=={0x1407a04,0x145278c}
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];mode=seed//2;obj=fc.sd.gs.OBJ;x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert len(x)==459 and len(y)==449 and x[:7]==[v,seed,obj,fc.SRC,fc.SRC2,*fc.CTRL]
        assert c["trace"][0]==v and [pc for pc in c["trace"] if pc in roots]==[v] and not set(c["trace"])&set(report["dead"])
        assert x[8:11]==(c["args"]+[0] if len(c["args"])==2 else c["args"])
        assert x[11+fc.SIZE:11+3*fc.SIZE]==y[1+fc.SIZE:1+3*fc.SIZE]
        rd=set();wr=set()
        if v in fc.VECTORS:
            separate=v==0x15617c4
            assert c["args"]==([obj,fc.SRC,fc.SRC2] if separate else [obj,fc.SRC])
            sp=fc.SRC2 if separate else fc.SRC+8
            rd=fc.sd.span(fc.SRC,4)|fc.sd.span(sp,16)|fc.sd.span(obj+8,8)
            wr=fc.sd.span(obj,4)|fc.sd.span(obj+8,24)
            assert y[0]==x[7]==0 and c["trace"].count(fc.CAS)==0
        elif v in fc.FACADES:
            assert c["args"]==[obj,fc.SRC,fc.SRC2] and x[7]==bias+points[0x145278c]["point"] and y[0]==0
            rd=fc.sd.span(fc.SRC,8)|fc.sd.span(fc.SRC2+8,16)|fc.sd.span(obj+16,16);wr=fc.sd.span(obj,32)
            for k,p in enumerate(fc.CTRL):
                if mode&(1<<k):rd|=fc.sd.span(p+8,4);wr|=fc.sd.span(p+8,4)
            assert c["trace"].count(fc.CAS)==int(bool(mode&1))+int(bool(mode&2))
            stores=[q+points[q]["store_offset"] for q in (0x1407a04,0x145278c)]
            assert [pc for pc in c["trace"] if pc in stores]==stores
        else:
            assert v==fc.BYTE
            first=(0,fc.SRC,fc.SRC+8,fc.SRC+32)[mode%4];dest=(0,obj,obj+8,obj+32)[mode//4]
            assert c["args"]==[first,first,dest] and y[0]==x[7]==dest and y[1:]==x[11:]
            assert c["trace"].count(0x1655e6c)==1 and 0x1655e6c+60 not in c["trace"]
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
    recon=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188p-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(recon/"semantic"/"pair_byte_copy.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"pair_byte_copy_evidence.json").read_bytes()==evidence and (out/"pair_byte_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/"pair_byte_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"pair_byte_copy_fixtures.txt")])==verdict
    for v in sorted(roots):
        if v in fc.VECTORS:
            model="ScalarVectorPairModel::Construct"
            domain=["actual_original_scalar_copy_and_empty_vector_construction","distinct_initialized_source_and_destination","null_storage_empty_vector","no_nonempty_copy_allocation_unwind_disposal_or_lifetime"]
        elif v in fc.FACADES:
            model="FacadeAsyncPairModel::Construct"
            domain=["actual_original_facade_pointer_and_AsyncResult_copy","exact_relocation_backed_primary_vptr_stores","distinct_nullable_positive_reference_controls","original_atomic_retain","no_release_allocation_unwind_or_concurrency"]
        else:
            model="EmptyRangeCopyModel::Copy"
            domain=["actual_original_byte_uninitialized_copy_closure","equal_input_pointers","exact_returned_destination","no_external_object_reads_writes","no_memmove_or_nonempty_copy"]
        ledger[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==162 and len(union)==31017 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==5184
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==163
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31011,new_roots_this_run=6,new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
