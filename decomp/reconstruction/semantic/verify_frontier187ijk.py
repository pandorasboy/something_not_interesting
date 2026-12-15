#!/usr/bin/env python3
"""Independent exact replay and cumulative audit of three member ownership families."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,concurrent.futures,importlib
import string_member as sm
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
SPECS=(
 ("string_member",16860120582,"6b560ed4fc9ce1f9f7942067c7f237aa581d94dc458de951245dc3f6eacb7a13","d6820b6020edf33e9728cff7b47c8edda85b2045a9386244ef84c517aa49a3d2","b41b8b623b1e33a02c00764edb02e771bddf734182683f3d147eb9246aa8db36"),
 ("external_session",16859114396,"e594b78093b5bbfd2cb07daf3f49a917f79c53bab3b19ce5c05f42e3fdbb1a6d","cbb19cecdf7abbe79350642ad685431a825babcb31b682dd4c1f4366910fe5f3","72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"),
 ("async_void",16859927311,"a6899fab94d26bddd2025728f2abf2ab9c5805d9d5597188628b6ad3aac34499","e4141cfae8bbe8a49f0dabc68e9daaea9c7431e0c7096954e8d0d56ad31969b8","3f6672cad7a982d2d5f54544fb253b4d843fec06b20a82bb090a2366cbaf3a0b"))
EXPECTED=({0x1453d08,0x14c2b1c,0x14c3730,0x14db914,0x169f364,0x169ff5c,0x16a23d0},{0x145ecf0,0x16a01ac},{0x14527fc})
def replay(spec,i,index):
    name,artifact,esh,fsh,vsh=spec
    assert name in ("string_member","external_session","async_void")
    rm=importlib.import_module(name)
    evidence=pinned(i/name/(name+"_evidence.json"),esh);report=json.loads(evidence)
    fixtures=pinned(i/name/(name+"_fixtures.txt"),fsh);verdict=pinned(i/name/"compiled-native-result.txt",vsh)
    roots=set(rm.ROOTS);n=len(roots);assert roots==EXPECTED[index]
    assert verdict==f"{n} distinct roots, {n*32} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==sm.mc.lift.SHA and report["source_catalog_artifact"]==sm.baseline.CATALOG and report["source_delta_artifact"]==sm.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==roots and len(report["models"])==n
    assert len(report["cases"])==n*32 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    if index<2:
        assert sum(len(c["fields"]) for c in report["cases"])==(928 if index==0 else 192)
        assert sum(len(c["decrements"]) for c in report["cases"])==(656 if index==0 else 136)
        assert all(report["descriptors"][str(v)]["rtti_path"] for v in rm.WRAPPERS)
    else:
        assert report["descriptor"]["outer_vptr"]["direct_D1_only"] is True and len(report["descriptor"]["outer_vptr"]["same_owner_slots"])==2 and report["descriptor"]["rtti_path"]
        assert sum(c["trace"].count(sm.bs.DECREF) for c in report["cases"])==52 and sum(bool(c["control"]) for c in report["cases"])==20
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187ijk-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/(name+"_evidence.json")).read_bytes()==evidence
        assert (out/(name+"_fixtures.txt")).read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(name+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/(name+"_fixtures.txt"))])==verdict
    return roots
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=sm.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert sm.bs.digest(data)==sm.mc.lift.SHA
    _,symbols=sm.mc.lift.read_elf(data)
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(replay,spec,i,index) for index,spec in enumerate(SPECS)]
        results=[f.result() for f in futures]
    assert tuple(results)==EXPECTED
    roots=set.union(*results)
    assert len(roots)==sum(map(len,results))==10 and roots<=defined-base-set(prior) and not roots&sm.baseline.EXCLUDED
    ranked={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==sm.GROUP for m in g["members"]}
    assert roots&ranked=={0x169f364,0x169ff5c,0x16a23d0,0x16a01ac,0x14527fc}
    new={}
    for v in sorted(roots):
        assert v in symbols
        if v in results[0]:
            objects=["initialized_String_backed_members","original_String_and_SmartPtr_atomic_nonterminal_release","normal_return_no_terminal_refcount_unwind_heap_release_or_concurrency"]
            if v in sm.WRAPPERS:objects+=["original_primary_and_RefCountedObject_base_vptr_stores"]
            if v in (sm.LEGAL,0x169f364):objects+=["original_nested_LegalOptInsKey_destruction"]
            model="StringMemberModel::"+("DestroyInternalResult" if v in sm.WRAPPERS else "DestroyMembers")
        elif v in results[1]:
            objects=["initialized_ExternalSessionInfo_GUID_and_String_backed_members","original_FeatureSwitch_and_RefCountedObject_vptr_stores","original_String_and_SmartPtr_atomic_nonterminal_release","normal_return_no_terminal_refcount_unwind_heap_release_or_concurrency"]
            model="ExternalSessionModel::"+("DestroyInternalResult" if v==0x16a01ac else "DestroyMembers")
        else:
            objects=["initialized_AsyncResult_void_pointer_D1_only_exact_same_owner_primary_slots","original_AsyncResultBase_getImpl_and_null_parent_branch","original_two_typed_SmartPtr_atomic_nonterminal_releases","normal_return_no_parent_detach_terminal_refcount_unwind_heap_release_or_concurrency"]
            model="AsyncResultVoidModel::DestroyResult"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps([]))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==115 and len(union)==30663 and union<=defined and not base&set(ledger) and not sm.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==3680
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==116
    summary=dict(elf_sha256=sm.mc.lift.SHA,parent_catalog_artifact=sm.baseline.CATALOG,parent_inventory_sha256=sm.baseline.INV_SHA,source_delta_artifact=sm.PARENT,source_evidence_artifacts=[s[1] for s in SPECS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30653,new_roots_this_run=len(new),new_native_compiled_cases_this_run=320,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(sm.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=sm.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
