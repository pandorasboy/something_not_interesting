#!/usr/bin/env python3
"""Catalog189 promotion: replay all 301 pinned post188 roots, retaining full historical verification and exact parent rows. No ledger-only promotion."""
import argparse,json,pathlib,shutil,tempfile
import verify_post188_preflight as pf
import verify_post187_consolidated as historical
from ordered_tree_single_erase import lift
BASE=0x100000
PREFLIGHT=16915782182
PREFLIGHT_SHA="44fec4a151aab8f70952abca30fdcc3c92dc83e029a7c0ba031c00b5163432c1"
MANIFEST_SHA="a978ff6bbfdf5c33d5ccdc3dc27d61426f24ca80a27cf3f2809f302b16e3f041"
PREFLIGHT_COMMIT="d57482232dc1536bbdb9754ae3b73ed411f4eb2e"
PARENT_TRANSITION_SHA="8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429"
PARENT_RECORDS={
    "catalog185-transition.json": "b61d2c441bfab1fa504d0a39d63b45aea1f257dce08ffe7dba3a1ec786cdfd07",
    "catalog186-rerevalidated-transition.json": "0a021775a81dba0100de9225951b2809e92771b9112a77d54cf1df30d96f074a",
    "catalog186-revalidated-transition.json": "d8d6a954d3b088076ce289b3c2ba1f3da697a3b61ef0253a5a41ebad15bff940",
    "catalog186-transition.json": "24ae2d51c6caa6d63dfed7b6c78a4054f0e0fd9d1e77c0aa7e38fd6a304ca56f",
    "catalog187-revalidated-transition.json": "dabae271273273e63ccb58a7a949ec8c7ff4b9e6216026b88931e58714e75ac3",
    "catalog187-transition.json": "a88fe822b48e43179151e1a3da7071e4baf8a31648265d2b28b4a87fa19c2711",
    "catalog188-transition.json": "8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429",
    "post185-historical-replay.json": "07d216d56d9514454673b0ad5d12d383798dc76fd0c07d2f2eba4407838db662",
    "post185-integration-replay.json": "052521316a0603d76d3ddfbc15f6c2cebbfb611bc638ca587f1fe1dc200b44f9",
    "post185-replayed-delta.tsv": "76683e943a2e7415f52dc7be0a85ad6244a573e18b37451f5b606e587a44dc40",
    "post185-rerevalidated-replay.json": "3a882b1b5995a53804e68dc73655cd34eb093dc97b6170157fbe8b6a001819a6",
    "post185-source-manifest.json": "82c88eaf33ebcd0ced4f3e8f5b134747007272b0985dfedfb00e4d995eb1bd30",
    "post186-historical-replay.json": "06234b5d8f58d84887e72819856a5f58e21ab8da3c073928e12a941f5e5e1268",
    "post186-integration-replay.json": "092f7d3ed6b8a38fa943826e3ba55eac4949129616daa938bff4bee026240a2a",
    "post186-replayed-delta.tsv": "feab0857a3b0c7dc01c4f35b73877551760944a16577e807fb0c1979f353a6b9",
    "post186-source-manifest.json": "1513801ea3f36add6118c5832fc99319c52cebe4a2e468ef3f85a3c26afb1193",
    "post187-integration-replay.json": "151590d967082d3202039069a20d304cebcaf1bdd49fb6012dc15e59e6b55017",
    "post187-replayed-delta.tsv": "529a6a9804c00cd8dd215e59b7cd7b85ed75c0fd9c1bb0e4ec1cbb441fb2b15f",
    "post187-source-manifest.json": "14b5732a0d23226968f266d8e7a1c8353fa00802758310e11abaecd0829167d2"
}

def check_preflight(inputs):
    post=inputs/"post188";p=post/"preflight"
    report=json.loads(pf.pinned(p/"consolidation-preflight.json",PREFLIGHT_SHA))
    assert pf.pinned(p/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()==(post/"source-manifest.json").read_bytes()
    raw,want=pf.final_ledger(post)
    assert pf.pinned(p/"verified-delta.tsv",pf.FINAL_SHA)==raw
    current,defined,base=pf.baseline(post)
    assert set(want)<=defined-base and not pf.EXCLUDED&(base|set(want))
    assert report["format"]=="gt403-post188-consolidation-preflight-v1" and report["source_commit"]==PREFLIGHT_COMMIT
    assert report["elf_sha256"]==lift.SHA==pf.ELF_SHA and report["manifest_sha256"]==MANIFEST_SHA
    assert report["parent_catalog_artifact"]==pf.CATALOG and report["parent_inventory_sha256"]==pf.INVENTORY_SHA
    assert report["source_ledger_artifact"]==pf.FINAL and report["source_ledger_sha256"]==pf.FINAL_SHA
    assert report["pinned_artifacts"]==70 and report["independent_stages"]==31
    assert report["defined_dynamic_starts"]==48120 and report["parent_modeled"]==30855
    assert report["new_roots"]==301 and report["native_compiled_comparisons"]==9632 and report["verified_union_count"]==31156
    assert report["remaining"]==16964 and report["lost_prior_roots"]==report["duplicate_roots"]==0 and not report["full_historical_replay"]
    assert set(report["retained_excluded_roots"])==pf.EXCLUDED
    stages=pf.manifest()["stages"];assert len(report["stages"])==len(stages)==31
    prior={}
    for s,e in zip(stages,report["stages"]):
        assert s["stage"]==e["stage"] and s["output"]==e["source_artifact"]
        p=pf.artifact(post,s["output"])
        ledger=pf.rows(pf.pinned(p/"verified-delta.tsv",e["ledger_sha256"]),True)
        assert all(ledger.get(v)==r for v,r in prior.items())
        new=set(ledger)-set(prior)
        assert all(want.get(v)==r for v,r in ledger.items()) and not new&base
        assert e["new_roots"]==len(new) and e["new_native_compiled_cases"]==sum(int(ledger[v]["native_compiled_cases"]) for v in new)
        assert e["cumulative_roots"]==len(ledger)==s["cumulative_roots"] and e["cumulative_cases"]==pf.case_count(ledger)
        prior=ledger
    assert prior==want
    parent=pf.artifact(post,pf.CATALOG)
    for name,digest in PARENT_RECORDS.items():pf.pinned(parent/name,digest)
    old_transition=json.loads(pf.pinned(parent/"catalog188-transition.json",PARENT_TRANSITION_SHA))
    assert old_transition["result_inventory_sha256"]==pf.INVENTORY_SHA
    assert old_transition["new_modeled"]==30855 and old_transition["exact_delta"]==307
    assert old_transition["lost_prior_roots"]==old_transition["duplicate_roots"]==0
    assert old_transition["ledger_sha256"]==historical.pf.FINAL_SHA
    assert old_transition["manifest_sha256"]==historical.MANIFEST_SHA
    assert old_transition["preflight_artifact"]==historical.PREFLIGHT
    assert old_transition["preflight_summary_sha256"]==historical.PREFLIGHT_SHA
    _,_,_,_,old_preflight=historical.check_preflight(inputs)
    original_replay=json.loads(pf.pinned(parent/"post187-integration-replay.json",old_transition["integration_replay_sha256"]))
    assert historical.pf.stable(original_replay)==historical.pf.stable(old_preflight)
    assert pf.pinned(parent/"post187-replayed-delta.tsv",historical.pf.FINAL_SHA)==(inputs/"post187"/"preflight"/"verified-delta.tsv").read_bytes()
    assert pf.pinned(parent/"post187-source-manifest.json",historical.MANIFEST_SHA)==historical.pf.manifest_bytes()
    print("Pinned post188 preflight and catalog188 historical transition validated",flush=True)
    return current,defined,base,want,report
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert base==BASE and pf.sha(data)==pf.ELF_SHA and lift.read_elf(data)==(text,symbols)
    elf=inputs/"libgrowtopia.so";assert data==elf.read_bytes()
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post188";dest=post/"integration-replay"
    # This is a new replay on the authorized ELF, not a promotion from the
    # existing preflight's verdict. Each historical script freshly compiles C++.
    got=pf.replay(post,elf,dest,parallel=2,workers=1)
    fresh=json.loads((dest/"consolidation-preflight.json").read_text())
    assert pf.stable(fresh)==pf.stable(preflight)
    assert (dest/"verified-delta.tsv").read_bytes()==(post/"preflight"/"verified-delta.tsv").read_bytes()
    assert got==want
    out={}
    for v,row in sorted(got.items()):
        a=v+base
        assert v in symbols and v in defined and v not in old and v not in pf.EXCLUDED
        assert names[a]==current[v]["name"] and a not in machine_rows and a not in existing and a not in out
        out[a]=dict(model=row["model"],native_cases=int(row["native_compiled_cases"]),
                    conditional_objects=json.loads(row["conditional_objects"]),callbacks=json.loads(row["callbacks"]),
                    conditional_incremental_frontier=True)
    assert len(out)==301 and sum(x["native_cases"] for x in out.values())==9632
    print("post188 exact pre-promotion union: 301 roots / 9632 native/compiled comparisons",flush=True)
    return out
def check_result(inputs,result):
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post188";fresh=post/"integration-replay"
    integration=json.loads((fresh/"consolidation-preflight.json").read_text())
    assert pf.stable(integration)==pf.stable(preflight)
    assert pf.pinned(fresh/"verified-delta.tsv",pf.FINAL_SHA)==pf.pinned(post/"preflight"/"verified-delta.tsv",pf.FINAL_SHA)
    assert pf.pinned(fresh/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()
    raw=(result/"native-functions.tsv").read_bytes()
    new=pf.rows(raw);summary=json.loads((result/"catalog-summary.json").read_text())
    assert new.keys()==current.keys()
    new_defined={v for v,r in new.items() if r["defined_symbol"]=="1"}
    new_modeled={v for v in new_defined if new[v]["machine_lift"] or new[v]["semantic_model"]}
    assert new_defined==defined and new_modeled==old|set(want) and len(new_modeled)==31156
    assert not old&set(want) and not new_modeled&pf.EXCLUDED
    assert summary["elf_sha256"]==pf.ELF_SHA and summary["defined_dynamic_starts"]==48120 and summary["unique_modeled_dynamic_starts"]==31156
    assert summary["conditional_incremental_frontier_models"]==1512 and summary["conditional_incremental_frontier_cases"]==46736
    # Exact preservation of the old rows, including previous replay counts,
    # classification, bindings, names, aliases/extents and machine coverage.
    for v in current.keys()-want.keys():
        assert new[v]==current[v],(hex(v),"previous catalog row changed",{k:(current[v][k],new[v][k]) for k in current[v] if current[v][k]!=new[v][k]})
    allowed={"semantic_model","semantic_kind","semantic_conditional_global_binding","semantic_conditional_object_bindings","semantic_conditional_call_bindings","semantic_native_replay_cases","semantic_compiled_cpp_replay_cases","semantic_replay_source","semantic_replay_fp_domain","next_review"}
    for v,row in want.items():
        before,after=current[v],new[v]
        assert before.keys()==after.keys()
        assert all(after[k]==before[k] for k in before.keys()-allowed),(hex(v),"native fields changed")
        assert after["semantic_model"]==row["model"] and not after["machine_lift"] and after["defined_symbol"]=="1"
        assert after["semantic_native_replay_cases"]==after["semantic_compiled_cpp_replay_cases"]==row["native_compiled_cases"]
        assert after["semantic_conditional_object_bindings"]==",".join(json.loads(row["conditional_objects"]))
        assert after["semantic_conditional_call_bindings"]==",".join(json.loads(row["callbacks"]))
        assert after["semantic_kind"]=="conditional_verified_incremental_frontier"
        assert after["semantic_replay_source"]=="unicorn_original_bounded_closure_or_concrete_dispatch_and_independent_compiled_cpp"
        assert not after["semantic_conditional_global_binding"] and not after["semantic_replay_fp_domain"]
    # Fresh historical.check_result verifies exact parent rows, all earlier
    # historical transitions and their replays using the freshly run stages.
    # Preserve the entire parent's record set byte-for-byte, and retain every
    # newly regenerated record separately rather than overwriting old evidence.
    parent=pf.artifact(post,pf.CATALOG)
    previous=json.loads(pf.pinned(parent/"catalog188-transition.json",PARENT_TRANSITION_SHA))
    with tempfile.TemporaryDirectory(prefix="gt403-catalog188-parent-") as tmp:
        tmp=pathlib.Path(tmp)
        for name in ("native-functions.tsv","catalog-summary.json"):
            shutil.copyfile(parent/name,tmp/name)
        historical.check_result(inputs,tmp)
        replayed=json.loads((tmp/"catalog188-transition.json").read_text())
        mutable={"integration_replay_sha256","parent_revalidated_transition_sha256"}
        assert {k:v for k,v in replayed.items() if k not in mutable}=={k:v for k,v in previous.items() if k not in mutable}
        for name,digest in PARENT_RECORDS.items():
            original=pf.pinned(parent/name,digest)
            regenerated=(tmp/name).read_bytes()
            if "transition" in name:
                skip={"integration_replay_sha256","parent_revalidated_transition_sha256"}
                assert {k:v for k,v in json.loads(original).items() if k not in skip}=={k:v for k,v in json.loads(regenerated).items() if k not in skip},name
            elif "replay.json" in name:
                assert pf.stable(json.loads(original))==pf.stable(json.loads(regenerated)),name
            else:
                assert original==regenerated,name
            (result/name).write_bytes(original)
            if regenerated!=original:(result/("catalog189-replay-"+name)).write_bytes(regenerated)
        assert set(p.name for p in tmp.iterdir())==set(PARENT_RECORDS)|{"native-functions.tsv","catalog-summary.json"}
        shutil.copyfile(tmp/"catalog188-transition.json",result/"catalog188-revalidated-transition.json")
    shutil.copyfile(fresh/"verified-delta.tsv",result/"post188-replayed-delta.tsv")
    shutil.copyfile(fresh/"consolidation-preflight.json",result/"post188-integration-replay.json")
    shutil.copyfile(fresh/"source-manifest.json",result/"post188-source-manifest.json")
    audit=dict(elf_sha256=pf.ELF_SHA,parent_catalog_artifact=pf.CATALOG,parent_inventory_sha256=pf.INVENTORY_SHA,
               ledger_artifact=pf.FINAL,ledger_sha256=pf.FINAL_SHA,preflight_artifact=PREFLIGHT,preflight_summary_sha256=PREFLIGHT_SHA,
               integration_replay_sha256=pf.sha((fresh/"consolidation-preflight.json").read_bytes()),
               manifest_sha256=MANIFEST_SHA,parent_transition_sha256=PARENT_TRANSITION_SHA,
               parent_revalidated_transition_sha256=pf.sha((result/"catalog188-revalidated-transition.json").read_bytes()),defined_starts=len(defined),prior_modeled=len(old),new_modeled=len(new_modeled),
               exact_delta=len(want),new_native_compiled_cases=pf.case_count(want),independent_stages=31,pinned_source_artifacts=70,
               unchanged_catalog_rows=len(current)-len(want),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(pf.EXCLUDED),
               result_inventory_sha256=pf.sha(raw))
    (result/"catalog189-transition.json").write_text(json.dumps(audit,indent=2)+"\n")
    print(json.dumps(audit,indent=2),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--result",type=pathlib.Path)
    a=p.parse_args()
    if a.result is not None:check_result(a.inputs,a.result)
    else:check_preflight(a.inputs)
if __name__=="__main__":main()
