#!/usr/bin/env python3
"""Independent Frontier188q scalar/member and SpaceId cache-entry copy replay."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import cache_scalar_copy as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16894138082
EVIDENCE_SHA="8fee8194889561b96b90d2aec893f7d8d4e65c8ba5584d57d36765cd221ea4d7"
FIXTURES_SHA="c818f2b9a991feffa729f46b95b777656c7bd252613d34ecff6c2ca2fa689012"
VERDICT_SHA="d6b7f21b0455f556929fe9cb81d9ec8a4e61cd4ef41482444d1af725d7ecb8dd"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.rb.digest(data)==fc.mc.lift.SHA
    _,symbols=fc.mc.lift.read_elf(data)
    folder=i/"copies"
    evidence=pinned(folder/"cache_scalar_copy_evidence.json",EVIDENCE_SHA);fixtures=pinned(folder/"cache_scalar_copy_fixtures.txt",FIXTURES_SHA);verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"16 distinct roots, 512 native/compiled comparisons passed\n"
    report=json.loads(evidence);roots={r["va"] for r in report["models"]}
    assert report["elf_sha256"]==fc.mc.lift.SHA and report["source_catalog_artifact"]==fc.baseline.CATALOG and report["source_delta_artifact"]==fc.PARENT and report["source_inspection_artifact"]==fc.INSPECTION
    assert roots==fc.ROOTS and len(report["models"])==16 and roots<=defined-base-set(prior) and roots<=set(symbols) and not roots&fc.baseline.EXCLUDED and not report["rejected"] and not report["closure_only"]
    assert all(r["native_cases"]==32 and r["name"]==current[r["va"]]["name"] for r in report["models"])
    ins=json.loads(pinned(i/"inspection"/"post188-cache-copy-inspection.json",fc.INS_SHA))
    spec,skip,point_offsets=fc.graph({r["va"]:r for r in ins["bodies"]})
    bodies={r["va"]:r for r in report["bodies"]}
    assert len(bodies)==len(report["bodies"])==138 and set(bodies)==set(spec) and set(bodies)-roots<=base|set(prior)
    assert len(report["cases"])==512 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert all(tuple(e["target_va"] for e in bodies[v]["edges"])==tuple(t for _,t in spec[v]) for v in bodies)
    assert all({e["offset"] for e in bodies[v]["inactive"]}==skip.get(v,set()) for v in bodies)
    assert sum(c["trace"].count(fc.CAS) for c in report["cases"])==592
    points={int(v):p for v,p in report["points"].items()}
    assert len(points)==24 and set(points)==set(point_offsets)
    paths={int(v):p for v,p in report["rtti_paths"].items()}
    assert set(paths)==set(points)-{0x1407a04}
    for v,path in paths.items():assert path[0]==points[v]["rtti"] and path[-1]==points[spec[v][0][1]]["rtti"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];mode=seed//2;obj=fc.sd.gs.OBJ;x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert len(x)==360 and len(y)==352 and x[:7]==[v,seed,obj,fc.SRC,*fc.CTRL]
        assert c["args"]==[obj,fc.SRC] and c["trace"][0]==v and [pc for pc in c["trace"] if pc in roots]==[v] and not set(c["trace"])&set(report["dead"])
        assert x[8+fc.SIZE:8+2*fc.SIZE]==y[fc.SIZE:2*fc.SIZE]
        if v in fc.VECTORS:
            rd=fc.sd.span(fc.SRC,24)|fc.sd.span(obj+8,8);wr=fc.sd.span(obj,32)
            assert x[7]==0 and c["trace"].count(fc.CAS)==0 and y[:8]==x[8+fc.SIZE:8+fc.SIZE+8] and y[8:32]==[0]*24
        else:
            cache=v in fc.CACHES;off=16 if cache else 8;member=fc.CACHES[v] if cache else 0x145278c
            fields=[8,24,32] if cache else [16,24]
            rd=fc.sd.span(fc.SRC+40,16) if cache else fc.sd.span(fc.SRC,8)
            wr=fc.sd.span(obj+40,16)|fc.sd.span(obj+8,8) if cache else fc.sd.span(obj,8)
            rd|=set().union(*(fc.sd.span(fc.SRC+f,8)|fc.sd.span(obj+f,8) for f in fields));wr|=fc.sd.span(obj+off,24)
            assert x[7]==bias+points[member]["point"] and int.from_bytes(bytes(y[off:off+8]),"little")==x[7]
            assert c["trace"].count(fc.CAS)==sum(bool(mode&(1<<k)) for k in range(len(fields)))
            for k,p in enumerate(fc.CTRL[:len(fields)]):
                if mode&(1<<k):rd|=fc.sd.span(p+8,4);wr|=fc.sd.span(p+8,4)
            chain=[0x1407a04]+([spec[member][0][1],member] if cache else [member])
            stores=[q+points[q]["store_offset"] for q in chain]
            assert [pc for pc in c["trace"] if pc in stores]==stores
            if cache:assert y[40:56]==x[8+fc.SIZE+40:8+fc.SIZE+56]
        assert c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
    recon=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188q-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(recon/"semantic"/"cache_scalar_copy.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"cache_scalar_copy_evidence.json").read_bytes()==evidence and (out/"cache_scalar_copy_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/"cache_scalar_copy_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"cache_scalar_copy_fixtures.txt")])==verdict
    for v in sorted(roots):
        if v in fc.VECTORS:
            model="ScalarVectorPairModel::Construct"
            domain=["actual_original_64bit_scalar_copy_and_empty_vector_construction","distinct_initialized_source_and_destination","null_storage_empty_vector","no_nonempty_copy_allocation_unwind_disposal_or_lifetime"]
        elif v in fc.FACADES:
            model="FacadeAsyncPairModel::Copy"
            domain=["actual_original_facade_pointer_and_AsyncResult_copy","exact_relocation_backed_primary_vptr_stores","distinct_nullable_positive_reference_controls","original_atomic_retain","no_release_allocation_unwind_or_concurrency"]
        else:
            model="SpaceIdCacheEntryModel::Copy"
            domain=["actual_original_SpaceId_and_typed_AsyncResultInternal_copy","three_distinct_nullable_positive_reference_controls","exact_relocation_backed_primary_vptr_stores","original_atomic_retains_and_16byte_tail_copy","no_release_allocation_unwind_or_concurrency"]
        ledger[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==178 and len(union)==31033 and union<=defined and not base&set(ledger) and not fc.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==5696
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==179
    summary=dict(elf_sha256=fc.mc.lift.SHA,parent_catalog_artifact=fc.baseline.CATALOG,parent_inventory_sha256=fc.baseline.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31017,new_roots_this_run=16,new_native_compiled_cases_this_run=512,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
