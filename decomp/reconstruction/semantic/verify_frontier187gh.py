#!/usr/bin/env python3
"""Independent audit of NotificationCustom ownership and typed deleteObject."""
import argparse,csv,json,os,pathlib,subprocess,tempfile,time,concurrent.futures
import notification_deque as nd
import delete_object as do
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
SPECS=(
 ("notification_deque","notification_deque",16857059619,"436e1fe4e995dee92c782cea9aebe57d30a2e8e9f92360a759d91ed3186f60ee","006a7cd21afa77d4c423ebafdf0d2ceb3917b844ccf2e37344cee1068c9421c9","b5b06916169b92303ac1e0d6d6af692ab912a9a4655d2633316aacf5c031b512"),
 ("delete_object","delete_object",16858625607,"3a11d8cd4b286d5b844ed58d6bf90cdb9784fd54abe535d5318e6a136301ec31","52b8ff16db5935200fcb704508f8d7580b5fc42259d7c4b84a04ac74f0ead4d1","7393e36242a1a0add060741c183cfc3dfc24fe2694e969a9a3fc46031833399b"))
def replay(spec,i):
    module,name,artifact,esh,fsh,vsh=spec
    rm=nd if module=="notification_deque" else do
    assert module in ("notification_deque","delete_object")
    ev=pinned(i/name/(name+"_evidence.json"),esh);report=json.loads(ev)
    fixtures=pinned(i/name/(name+"_fixtures.txt"),fsh);verdict=pinned(i/name/"compiled-native-result.txt",vsh)
    roots=set(rm.ROOTS);n=len(roots)
    assert verdict==f"{n} distinct roots, {n*32} native/compiled comparisons passed\n".encode()
    assert report["elf_sha256"]==nd.mc.lift.SHA and report["source_catalog_artifact"]==nd.baseline.CATALOG and report["source_delta_artifact"]==nd.PARENT
    assert report["coverage_credit_pending_compiled_comparison"] is True and not report["rejected"] and set(report["models"])==roots and len(report["models"])==n
    assert len(report["cases"])==n*32 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    if rm==nd:
        assert set(report["descriptor"]["roots"])==roots and report["descriptor"]["rtti_path"]
        assert sum(len(c["elements"]) for c in report["cases"])==316
        assert sum(len(c["dec"]) for c in report["cases"])==1396
        assert sum(e[0]==1 for c in report["cases"] for e in c["events"])==54
        assert sum(e[0]==3 for c in report["cases"] for e in c["events"])==32
    else:
        assert {int(v) for v in report["descriptors"]}==roots
        assert all(d["virtual"]["rtti_path"] and d["virtual"]["slot"]==d["virtual"]["point"] for d in report["descriptors"].values())
        assert sum(len(c["events"]) for c in report["cases"])==1080
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier187gh-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        rm.generate(argparse.Namespace(inputs=i,out=out))
        assert (out/(name+"_evidence.json")).read_bytes()==ev
        assert (out/(name+"_fixtures.txt")).read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/(name+"_native.cpp")),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/(name+"_fixtures.txt"))])==verdict
    return roots
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args();start=time.monotonic();i=a.inputs
    current,defined,base,ledger,rank=nd.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert nd.bs.digest(data)==nd.mc.lift.SHA
    _,symbols=nd.mc.lift.read_elf(data)
    # Separate processes are required because setup mutates module-level ELF state.
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(replay,spec,i) for spec in SPECS]
        results=[f.result() for f in futures]
    assert results==[set(nd.ROOTS),set(do.ROOTS)] and not results[0]&results[1]
    roots=results[0]|results[1]
    assert len(roots)==20 and roots<=defined-base-set(prior) and not roots&nd.baseline.EXCLUDED
    ranked={m["va"] for g in rank["groups"] if g["skeleton_sha256"]==do.GROUP for m in g["members"]}
    assert ranked-base-set(prior)==results[1]
    new={}
    for v in sorted(roots):
        assert v in symbols
        if v in results[0]:
            objects=["initialized_valid_three_node_deque_104_byte_elements" if v!=nd.NOTIFY else "initialized_concrete_NotificationCustom_receiver","original_six_String_backed_members_including_three_GUID_wrappers","original_primary_and_base_vptr_stores_and_atomic_nonterminal_refcount_release","normal_return_no_real_heap_release_terminal_refcount_or_unwind"]
            callbacks=[]
            if v==nd.FULL:
                objects+=["original_deque_base_node_map_cleanup"]
                callbacks=["synthetic_typed_allocator_node_and_map_deallocate"]
            model="NotificationDequeModel::"+{nd.WRAPPER:"DestroyData",nd.AUX:"DestroyDataAux",nd.FULL:"DestroyDeque",nd.RANGE:"DestroyRange",nd.NOTIFY:"DestroyNotification"}[v]
        else:
            objects=["initialized_null_or_exact_primary_concrete_receiver","original_reference_clear_before_non_deleting_destructor_dispatch","original_typed_freeMemory_wrapper_and_local_reference_clear","exact_source_and_line_forwarding","normal_return_no_real_lifetime_heap_or_unwind"]
            callbacks=["synthetic_exact_primary_D1_D2_destructor","synthetic_defined_EalMemFree:_Z10EalMemFreePv"]
            model="DeleteObjectModel::Destroy"
        new[v]=dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(objects),callbacks=json.dumps(callbacks))
    ledger.update(new);assert all(ledger[v]==row for v,row in prior.items())
    union=base|set(ledger)
    assert len(base)==30548 and len(defined)==48120 and len(ledger)==105 and len(union)==30653 and union<=defined and not base&set(ledger) and not nd.baseline.EXCLUDED&union
    comparisons=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert comparisons==3360
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==106
    summary=dict(elf_sha256=nd.mc.lift.SHA,parent_catalog_artifact=nd.baseline.CATALOG,parent_inventory_sha256=nd.baseline.INV_SHA,source_delta_artifact=nd.PARENT,source_evidence_artifacts=[s[2] for s in SPECS],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=30633,new_roots_this_run=len(new),new_native_compiled_cases_this_run=640,verified_new_roots=len(ledger),verified_new_native_compiled_cases=comparisons,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(nd.baseline.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=nd.bs.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
