#!/usr/bin/env python3
"""Independent Frontier188y actual tree/RTTI replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import renderer_lookup_cast as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16905286857
EVIDENCE_SHA="3bccf48f9f783eb3e84335d23a758b8078012bdbf55b08da3c7432924399907a"
FIXTURES_SHA="559d089b3ba6e7c14241066feb883ed740efcb91f78e302a1a044b0e607eeaf1"
VERDICT_SHA="6fe58887d0a8dcade959a19e348052adae5c77873256bcd46b55ab3a47bbef26"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"renderer_lookup_cast_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"renderer_lookup_cast_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"11 distinct roots, 352 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.INSPECT and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==11 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==352 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    from collections import Counter
    counts=Counter()
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"]
        assert d["owner_path"][-1]=="_ZTI18AvatarRenderObject" and len(d["root_slots"])==1
        assert d["root_slots"][0]["target_va"]==v and d["dest_path"]==[d["dest"],fc.SOURCE]
        assert [x["target_va"] for x in d["bindings"][:2]]==[fc.LOOKUP,fc.CAST]
        assert d["bindings"][2]["kind"]=="defined_plt" and d["bindings"][2]["target_va"] in defined
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32)
        assert len(x)==14 and len(y)==11 and x[:3]==[v,seed,bias] and x[3] in (0,fc.DATA)
        live=bool(x[3]);kind=x[7];assert kind in (0,1,2)
        keys=x[8:11];values=x[11:14];assert len(set(keys))==3
        hits=[val for key,val in zip(keys,values) if key==x[5]]
        lookup=hits[0] if live and not x[6] and hits else 0
        cast=lookup if kind==0 else 0
        assert y[:5]==[bias+d["bindings"][2]["target_va"] if cast else fc.STOP,fc.OBJ if d["particle"] and not live else cast,x[3] if d["particle"] else x[4],lookup,cast]
        assert c["entries"]==([fc.LOOKUP] if live else [])+([fc.CAST,fc.CLASS] if lookup and kind==2 else [fc.CAST,fc.SI,fc.CLASS] if lookup and kind==1 else [fc.CAST,fc.SI] if lookup else [])
        assert c["trace"][0]==v and c["trace"][-1]==(d["bindings"][2]["branch_va"]+12 if cast else v+(76 if d["particle"] else 72))
        assert len(c["gp_in"])==len(c["gp_out"])==31 and c["gp_in"][19:]==c["gp_out"][19:] and c["gp_out"][0]==y[1] and len(c["fp"])==32
        assert c["reads"]==sorted(set(c["reads"])) and c["writes"]==sorted(set(c["writes"])) and len(c["reads"])==y[8] and len(c["writes"])==y[9]
        assert len(c["strcmp"])==y[6]==(2 if lookup and kind==1 else 0)
        assert sum(e[3] for e in c["strcmp"])==y[7]
        names=[bytes.fromhex(n) for n in c["type_names"]];assert all(n.endswith(b"\0") for n in names)
        if c["strcmp"]:
            for event,b in zip(c["strcmp"],(names[1],names[0])):
                lhs=names[2];n=next(i for i,(l,r) in enumerate(zip(lhs,b)) if l!=r or l==0)
                assert event[2:]==[(lhs[n]-b[n])&fc.MASK,n+1]
        counts[(live,bool(lookup),bool(cast),kind)]+=1
    assert counts=={(False,False,False,0):44,(True,False,False,0):132,(True,True,True,0):88,(True,True,False,1):66,(True,True,False,2):22}
    assert sum(len(c["strcmp"]) for c in report["cases"])==132
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188y-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"renderer_lookup_cast.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"renderer_lookup_cast_evidence.json").read_bytes()==evidence
        assert (out/"renderer_lookup_cast_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"renderer_lookup_cast_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"renderer_lookup_cast_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_renderer_tree_lookup_and_dynamic_cast","initialized_concrete_3_node_signed_key_tree_or_empty","null_data_missing_or_null_value_matching_and_incompatible_concrete_RTTI","actual_SI_and_class_do_dyncast","exact_immutable_type_name_strcmp_import_boundary","exact_typed_target_entry_no_callee_execution","no_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["bindings"][2]["symbol"],"strcmp:exact_unsigned_byte_comparison_of_original_immutable_RTTI_names"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="RendererLookupCastModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==221 and len(union)==31076 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==7072
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==222
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31065,new_roots_this_run=11,new_native_compiled_cases_this_run=352,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
