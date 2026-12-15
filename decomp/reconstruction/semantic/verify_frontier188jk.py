#!/usr/bin/env python3
"""Independent Frontier188j/k direct-entry empty-range replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import empty_statcard_copy as j
import empty_raw_copy as k
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
SPECS=(
    (j,"empty_statcard_copy",16890080257,"7f4543825c65eebfcaa638a7d8cd9928e141379cd19ea0b4e73ad30e60b45c67","2b3ee95fb14d73f9fb7c1befaabb237948ca61af4e4017d90d8368a59e73e67f","f89551d97da2c92f1c06cb5a6d0081ec9fbbec5a81cd67f37aa406ee9c28ada7","statcard",1),
    (k,"empty_raw_copy",16889196488,"e84339ab92d4d32503d3e0aa7e9d14cd3f47b4884efaecf14e889c18ad265639","5389358fa9b78c1c25ab1349a7ecce446923df60f48784b9c7e0dfa1a7bfcb6e","d2415c27dc26898420040c4d253e49ec89cec5c928b1e1912ec4d844b3eabed9","rawcopy",44),
)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=j.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert j.rb.digest(data)==j.mc.lift.SHA
    _,symbols=j.mc.lift.read_elf(data)
    recon=pathlib.Path(__file__).resolve().parents[1]
    roots=set()
    for mod,name,artifact,esh,fsh,vsh,folder,n in SPECS:
        evidence=pinned(i/folder/(name+"_evidence.json"),esh)
        fixtures=pinned(i/folder/(name+"_fixtures.txt"),fsh)
        verdict=pinned(i/folder/"compiled-native-result.txt",vsh)
        assert verdict==f"{n} distinct root{'s' if n!=1 else ''}, {n*32} native/compiled comparisons passed\n".encode()
        report=json.loads(evidence);rr={r["va"] for r in report["models"]}
        assert report["elf_sha256"]==j.mc.lift.SHA and report["source_catalog_artifact"]==j.baseline.CATALOG and report["source_delta_artifact"]==j.PARENT
        assert report["source_inspection_artifact" if mod is j else "source_rank_artifact"]==(j.INSPECTION if mod is j else j.baseline.RANK)
        assert not report["rejected"] and not report["closure_only"] and len(rr)==len(report["models"])==n and rr==mod.ROOTS
        assert rr<=defined-base-set(prior) and rr<=set(symbols) and not rr&(roots|j.baseline.EXCLUDED)
        roots.update(rr)
        assert all(m["native_cases"]==32 and m["name"]==current[m["va"]]["name"] for m in report["models"])
        cases=report["cases"];assert len(cases)==n*32 and {(c["va"],c["seed"]) for c in cases}=={(v,s) for v in rr for s in range(32)}
        for c in cases:
            v=c["va"];seed=c["seed"];mode=seed//2;stride=120 if mod is j else k.STRIDES[v]
            first=(0,mod.SRC,mod.SRC+stride,mod.SRC+2*stride)[mode%4]
            dest=(0,mod.DST,mod.DST+stride,mod.DST+2*stride)[mode//4]
            assert c["args"]==[first,first,dest,mod.ALLOC] and c["result"]==dest and not c["reads"] and not c["writes"] and c["trace"][0]==v
            if mod is j:
                assert len(c["slot_reads"])==16 and c["trace"].count(j.CMP)==1 and c["trace"].count(j.BASE)==2 and not set(c["trace"])&set(report["dead"])
            else:
                assert not c["slot_reads"] and c["trace"]==[v+o for o in (*range(0,40,4),*range(88,112,4),*range(152,164,4))]
        if mod is j:
            assert {r["va"] for r in report["bodies"]}=={j.ROOT,j.CMP,j.BASE} and {j.CMP,j.BASE}<=base
        else:
            assert all(m["stride"]==k.STRIDES[m["va"]] and {e["offset"] for e in m["inactive_edges"]}==k.DEAD for m in report["models"])
        with tempfile.TemporaryDirectory(prefix="gt403-frontier188jk-") as tmp:
            tmp=pathlib.Path(tmp);out=tmp/"verified"
            subprocess.run([sys.executable,str(recon/"semantic"/(name+".py")),"--inputs",str(i),"--out",str(out)],check=True)
            assert (out/(name+"_evidence.json")).read_bytes()==evidence
            assert (out/(name+"_fixtures.txt")).read_bytes()==fixtures
            exe=tmp/"native"
            subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(recon/"include"),str(recon/"tests"/(name+"_native.cpp")),"-o",str(exe)],check=True)
            assert subprocess.check_output([str(exe),str(out/(name+"_fixtures.txt"))])==verdict
        for v in sorted(rr):
            domain=["actual_original_direct_entry_equal_input_iterators","null_or_aligned_synthetic_storage","returned_output_pointer_exact","no_external_object_reads_writes","no_element_construction_allocation_unwind_nonempty_copy_or_lifetime"]
            domain.append("typed_iterator_comparison_original_closure" if mod is j else "raw_pointer_comparison_no_call_on_empty_path")
            ledger[v]=dict(elf_va=f"{v:08x}",model="EmptyRangeCopyModel::Copy",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks="[]")
    assert len(roots)==45 and all(ledger.get(v)==r for v,r in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==115 and len(union)==30970 and union<=defined and not base&set(ledger) and not j.baseline.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==3680
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][key] for key in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==116
    summary=dict(elf_sha256=j.mc.lift.SHA,parent_catalog_artifact=j.baseline.CATALOG,parent_inventory_sha256=j.baseline.INV_SHA,source_delta_artifact=j.PARENT,source_evidence_artifacts=[s[2] for s in SPECS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30925,new_roots_this_run=45,new_native_compiled_cases_this_run=1440,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(j.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=j.rb.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
