#!/usr/bin/env python3
"""Catalog186 promotion: replay all 300 pinned post185 roots, preserving the
full historical verifier chain and exact parent inventory. No ledger-only
promotion; the integration independently executes the 19 verifier stages."""
import argparse,json,pathlib,shutil,tempfile
import verify_post185_preflight as pf
import verify_post184_consolidated as historical
from ordered_tree_single_erase import lift
BASE=0x100000
PREFLIGHT=16797771153
PREFLIGHT_SHA="be6b1e86ac5f5826bb65a602f9ed5a8ce5174a632d6b5072e5b4bdcd7becf941"
MANIFEST_SHA="82c88eaf33ebcd0ced4f3e8f5b134747007272b0985dfedfb00e4d995eb1bd30"
PREFLIGHT_COMMIT="b475dfb7fc99d9716839cc1f7b9c5f8b08ec1851"
PARENT_TRANSITION_SHA="b61d2c441bfab1fa504d0a39d63b45aea1f257dce08ffe7dba3a1ec786cdfd07"
def check_preflight(inputs):
    post=inputs/"post185";p=post/"preflight"
    report=json.loads(pf.pinned(p/"consolidation-preflight.json",PREFLIGHT_SHA))
    assert pf.pinned(p/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()==(post/"source-manifest.json").read_bytes()
    raw,want=pf.final_ledger(post)
    assert pf.pinned(p/"verified-delta.tsv",pf.FINAL_SHA)==raw
    current,defined,base=pf.baseline(post)
    assert set(want)<=defined-base and not pf.EXCLUDED&(base|set(want))
    assert report["format"]=="gt403-post185-consolidation-preflight-v1" and report["source_commit"]==PREFLIGHT_COMMIT
    assert report["elf_sha256"]==lift.SHA==pf.ELF_SHA and report["manifest_sha256"]==MANIFEST_SHA
    assert report["parent_catalog_artifact"]==pf.CATALOG and report["parent_inventory_sha256"]==pf.INVENTORY_SHA
    assert report["source_ledger_artifact"]==pf.FINAL and report["source_ledger_sha256"]==pf.FINAL_SHA
    assert report["pinned_artifacts"]==63 and report["independent_stages"]==19
    assert report["defined_dynamic_starts"]==48120 and report["parent_modeled"]==29947
    assert report["new_roots"]==300 and report["native_compiled_comparisons"]==9696 and report["verified_union_count"]==30247
    assert report["remaining"]==17873 and report["lost_prior_roots"]==report["duplicate_roots"]==0 and not report["full_historical_replay"]
    assert set(report["retained_excluded_roots"])==pf.EXCLUDED
    stages=pf.manifest()["stages"];assert len(report["stages"])==len(stages)==19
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
    # Retain the former exact catalog185 transition check in addition to the
    # actual full historical verifier replay performed by the unchanged chain.
    parent=pf.artifact(post,pf.CATALOG)
    old_transition=pf.pinned(parent/"catalog185-transition.json",PARENT_TRANSITION_SHA)
    with tempfile.TemporaryDirectory(prefix="gt403-catalog185-parent-") as tmp:
        tmp=pathlib.Path(tmp)
        for name in ("native-functions.tsv","catalog-summary.json"):
            shutil.copyfile(parent/name,tmp/name)
        historical.check_result(inputs,tmp)
        assert (tmp/"catalog185-transition.json").read_bytes()==old_transition
    print("Pinned post185 preflight and exact catalog185 historical transition validated",flush=True)
    return current,defined,base,want,report
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert base==BASE and pf.sha(data)==pf.ELF_SHA and lift.read_elf(data)==(text,symbols)
    elf=inputs/"libgrowtopia.so";assert data==elf.read_bytes()
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post185";dest=post/"integration-replay"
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
    assert len(out)==300 and sum(x["native_cases"] for x in out.values())==9696
    print("post185 exact pre-promotion union: 300 roots / 9696 native/compiled comparisons",flush=True)
    return out
def check_result(inputs,result):
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post185";fresh=post/"integration-replay"
    integration=json.loads((fresh/"consolidation-preflight.json").read_text())
    assert pf.stable(integration)==pf.stable(preflight)
    assert pf.pinned(fresh/"verified-delta.tsv",pf.FINAL_SHA)==pf.pinned(post/"preflight"/"verified-delta.tsv",pf.FINAL_SHA)
    assert pf.pinned(fresh/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()
    raw=(result/"native-functions.tsv").read_bytes()
    new=pf.rows(raw);summary=json.loads((result/"catalog-summary.json").read_text())
    assert new.keys()==current.keys()
    new_defined={v for v,r in new.items() if r["defined_symbol"]=="1"}
    new_modeled={v for v in new_defined if new[v]["machine_lift"] or new[v]["semantic_model"]}
    assert new_defined==defined and new_modeled==old|set(want) and len(new_modeled)==30247
    assert not old&set(want) and not new_modeled&pf.EXCLUDED
    assert summary["elf_sha256"]==pf.ELF_SHA and summary["defined_dynamic_starts"]==48120 and summary["unique_modeled_dynamic_starts"]==30247
    assert summary["conditional_incremental_frontier_models"]==603 and summary["conditional_incremental_frontier_cases"]==17648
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
    # Preserve the exact old transition and new independently regenerated
    # incremental ledger/evidence in the whole-catalog artifact.
    parent=pf.artifact(post,pf.CATALOG)
    (result/"catalog185-transition.json").write_bytes(pf.pinned(parent/"catalog185-transition.json",PARENT_TRANSITION_SHA))
    shutil.copyfile(fresh/"verified-delta.tsv",result/"post185-replayed-delta.tsv")
    shutil.copyfile(fresh/"consolidation-preflight.json",result/"post185-integration-replay.json")
    shutil.copyfile(fresh/"source-manifest.json",result/"post185-source-manifest.json")
    audit=dict(elf_sha256=pf.ELF_SHA,parent_catalog_artifact=pf.CATALOG,parent_inventory_sha256=pf.INVENTORY_SHA,
               ledger_artifact=pf.FINAL,ledger_sha256=pf.FINAL_SHA,preflight_artifact=PREFLIGHT,preflight_summary_sha256=PREFLIGHT_SHA,
               integration_replay_sha256=pf.sha((fresh/"consolidation-preflight.json").read_bytes()),
               manifest_sha256=MANIFEST_SHA,defined_starts=len(defined),prior_modeled=len(old),new_modeled=len(new_modeled),
               exact_delta=len(want),new_native_compiled_cases=pf.case_count(want),independent_stages=19,pinned_source_artifacts=63,
               unchanged_catalog_rows=len(current)-len(want),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(pf.EXCLUDED),
               result_inventory_sha256=pf.sha(raw))
    (result/"catalog186-transition.json").write_text(json.dumps(audit,indent=2)+"\n")
    print(json.dumps(audit,indent=2),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--result",type=pathlib.Path)
    a=p.parse_args()
    if a.result is not None:check_result(a.inputs,a.result)
    else:check_preflight(a.inputs)
if __name__=="__main__":main()
