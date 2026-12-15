#!/usr/bin/env python3
"""Independent Frontier188s one- and three-Boolean render forwarding replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import render_multi_bool_tail as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16897082014
EVIDENCE_SHA="5e125a97207e7e837328b5fdabea6890db82c6602fc7ee8f2e0bff0c420366c0"
FIXTURES_SHA="b28cc64922db6a50d942e57d6588e453f521706406772ca58317e41a646cf11d"
VERDICT_SHA="b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"render_multi_bool_tail_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"render_multi_bool_tail_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"7 distinct roots, 224 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS-{0x11124d4} and len(report["models"])==7 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==224 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert {d["target"] for d in desc.values()}=={fc.TARGETS[v] for v in roots} and not set(fc.TARGETS.values())&(base|set(prior)|roots)
    assert len({c["target"] for c in report["cases"]})==4
    assert report["rejected"]==[dict(va=0x11124d4,name=current[0x11124d4]["name"],body_sha256="0ca02f60f603e7333d57fd3d0c61863c2fc0b64c6bcef2e21e5699ac75b1ef1e",reason="missing_unique_primary_slot",matching_slots=[],rtti_path=["_ZTI24InfestedHairRenderObject","_ZTI25GenericAvatarRenderObject"],target=0xff3460)]
    assert 0x11124d4 not in base|set(prior)|roots
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"] and d["target"]==fc.TARGETS[v]
        assert d["target_name"]==current[d["target"]]["name"] and d["target_size"]==int(current[d["target"]]["symbol_extent_bytes"])
        assert d["rtti_path"]==["_ZTI"+str(len(d["owner"]))+d["owner"],*(["_ZTI26AttackFrameHatRenderObject"] if v==0x10218a4 else []),"_ZTI25GenericAvatarRenderObject"]
        assert d["positions"]==([3,4,5] if v in fc.TRIPLE else [3]) and fc.GROUPS[d["group"]]==tuple(d["positions"])
        assert d["root_slot"]["target_va"]==v and d["binding"]["target_va"]==d["target"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);rec=d["binding"];slot=bias+rec["slot_va"];target=bias+d["target"]
        assert len(x)==102 and len(y)==100 and x[:5]==[v,seed,bias,slot,fc.OBJ+64]
        assert x[5]==fc.SP and x[6]==(seed//2)<<28 and x[7]==x[4] and x[37]==fc.STOP
        assert c["target"]==d["target"] and c["trace"]==[*range(v,v+4*(len(d["positions"])+1),4),*range(rec["branch_va"],rec["branch_va"]+16,4)]
        assert c["reads"]==list(range(slot,slot+8)) and not c["writes"]
        gp=x[7:38]
        for j,k in enumerate(d["positions"]):
            assert gp[k]&1==((seed//2)>>j)&1
            gp[k]&=1
        gp[16]=slot;gp[17]=target
        assert y==[target,x[5],x[6],*gp,*x[38:],8,0]
    for v in fc.TRIPLE:
        assert {tuple(c["result"][3+k] for k in (3,4,5)) for c in report["cases"] if c["va"]==v}=={(a,b,c) for a in (0,1) for b in (0,1) for c in (0,1)}
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188s-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"render_multi_bool_tail.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"render_multi_bool_tail_evidence.json").read_bytes()==evidence
        assert (out/"render_multi_bool_tail_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"render_multi_bool_tail_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"render_multi_bool_tail_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_named_render_tail_forwarding","unique_zero_offset_RTTI_inheritance_path","exact_defined_base_method_signature_and_relocation","boolean_low_bit_normalization","all_other_GP_and_FP_arguments_preserved","no_render_target_execution_GPU_or_lifetime"]
        callbacks=["exact_unexecuted_target_entry:"+d["binding"]["symbol"]]
        ledger[v]=dict(elf_va=f"{v:08x}",model="RenderBooleanTailModel::Forward",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==194 and len(union)==31049 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==6208
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==195
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31042,new_roots_this_run=7,new_native_compiled_cases_this_run=224,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
