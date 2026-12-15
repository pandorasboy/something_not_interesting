#!/usr/bin/env python3
"""Catalog187 promotion: replay all 301 pinned post186 roots, preserving the
full historical verifier chain and exact parent inventory. No ledger-only
promotion; the integration independently executes the 10 verifier stages."""
import argparse,json,pathlib,shutil,tempfile
import verify_post186_preflight as pf
import verify_post185_consolidated as historical
from ordered_tree_single_erase import lift
BASE=0x100000
PREFLIGHT=16852105296
PREFLIGHT_SHA="9bf1708ebf77f8cce11bddc1d761c9dc84107188fff275d10c996982bc83fc63"
MANIFEST_SHA="1513801ea3f36add6118c5832fc99319c52cebe4a2e468ef3f85a3c26afb1193"
PREFLIGHT_COMMIT="f160628aa486dba71398b3ddbbc250bea819d484"
PARENT_TRANSITION_SHA="24ae2d51c6caa6d63dfed7b6c78a4054f0e0fd9d1e77c0aa7e38fd6a304ca56f"
def check_preflight(inputs):
    post=inputs/"post186";p=post/"preflight"
    report=json.loads(pf.pinned(p/"consolidation-preflight.json",PREFLIGHT_SHA))
    assert pf.pinned(p/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()==(post/"source-manifest.json").read_bytes()
    raw,want=pf.final_ledger(post)
    assert pf.pinned(p/"verified-delta.tsv",pf.FINAL_SHA)==raw
    current,defined,base=pf.baseline(post)
    assert set(want)<=defined-base and not pf.EXCLUDED&(base|set(want))
    assert report["format"]=="gt403-post186-consolidation-preflight-v1" and report["source_commit"]==PREFLIGHT_COMMIT
    assert report["elf_sha256"]==lift.SHA==pf.ELF_SHA and report["manifest_sha256"]==MANIFEST_SHA
    assert report["parent_catalog_artifact"]==pf.CATALOG and report["parent_inventory_sha256"]==pf.INVENTORY_SHA
    assert report["source_ledger_artifact"]==pf.FINAL and report["source_ledger_sha256"]==pf.FINAL_SHA
    assert report["pinned_artifacts"]==73 and report["independent_stages"]==10
    assert report["defined_dynamic_starts"]==48120 and report["parent_modeled"]==30247
    assert report["new_roots"]==301 and report["native_compiled_comparisons"]==9632 and report["verified_union_count"]==30548
    assert report["remaining"]==17572 and report["lost_prior_roots"]==report["duplicate_roots"]==0 and not report["full_historical_replay"]
    assert set(report["retained_excluded_roots"])==pf.EXCLUDED
    stages=pf.manifest()["stages"];assert len(report["stages"])==len(stages)==10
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
    # Validate the pinned previous transition and its original evidence.
    # The historical verifier still replays post185 during the full build.
    parent=pf.artifact(post,pf.CATALOG)
    old_transition=json.loads(pf.pinned(parent/"catalog186-transition.json",PARENT_TRANSITION_SHA))
    assert old_transition["result_inventory_sha256"]==pf.INVENTORY_SHA
    assert old_transition["new_modeled"]==30247 and old_transition["exact_delta"]==300
    assert old_transition["lost_prior_roots"]==old_transition["duplicate_roots"]==0
    assert old_transition["ledger_sha256"]==historical.pf.FINAL_SHA
    assert old_transition["manifest_sha256"]==historical.MANIFEST_SHA
    assert old_transition["preflight_artifact"]==historical.PREFLIGHT
    assert old_transition["preflight_summary_sha256"]==historical.PREFLIGHT_SHA
    _,_,_,_,old_preflight=historical.check_preflight(inputs)
    original_replay=json.loads(pf.pinned(parent/"post185-integration-replay.json",old_transition["integration_replay_sha256"]))
    assert historical.pf.stable(original_replay)==historical.pf.stable(old_preflight)
    assert pf.pinned(parent/"post185-replayed-delta.tsv",historical.pf.FINAL_SHA)==(inputs/"post185"/"preflight"/"verified-delta.tsv").read_bytes()
    assert pf.pinned(parent/"post185-source-manifest.json",historical.MANIFEST_SHA)==historical.pf.manifest_bytes()
    pf.pinned(parent/"catalog185-transition.json",historical.PARENT_TRANSITION_SHA)
    print("Pinned post186 preflight and catalog186 historical transition validated",flush=True)
    return current,defined,base,want,report
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert base==BASE and pf.sha(data)==pf.ELF_SHA and lift.read_elf(data)==(text,symbols)
    elf=inputs/"libgrowtopia.so";assert data==elf.read_bytes()
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post186";dest=post/"integration-replay"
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
    print("post186 exact pre-promotion union: 301 roots / 9632 native/compiled comparisons",flush=True)
    return out
def check_result(inputs,result):
    current,defined,old,want,preflight=check_preflight(inputs)
    post=inputs/"post186";fresh=post/"integration-replay"
    integration=json.loads((fresh/"consolidation-preflight.json").read_text())
    assert pf.stable(integration)==pf.stable(preflight)
    assert pf.pinned(fresh/"verified-delta.tsv",pf.FINAL_SHA)==pf.pinned(post/"preflight"/"verified-delta.tsv",pf.FINAL_SHA)
    assert pf.pinned(fresh/"source-manifest.json",MANIFEST_SHA)==pf.manifest_bytes()
    raw=(result/"native-functions.tsv").read_bytes()
    new=pf.rows(raw);summary=json.loads((result/"catalog-summary.json").read_text())
    assert new.keys()==current.keys()
    new_defined={v for v,r in new.items() if r["defined_symbol"]=="1"}
    new_modeled={v for v in new_defined if new[v]["machine_lift"] or new[v]["semantic_model"]}
    assert new_defined==defined and new_modeled==old|set(want) and len(new_modeled)==30548
    assert not old&set(want) and not new_modeled&pf.EXCLUDED
    assert summary["elf_sha256"]==pf.ELF_SHA and summary["defined_dynamic_starts"]==48120 and summary["unique_modeled_dynamic_starts"]==30548
    assert summary["conditional_incremental_frontier_models"]==904 and summary["conditional_incremental_frontier_cases"]==27280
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
    # Independently revalidate the catalog186 transition using the historical
    # full-build replay, then preserve both original transition records.
    parent=pf.artifact(post,pf.CATALOG)
    previous_bytes=pf.pinned(parent/"catalog186-transition.json",PARENT_TRANSITION_SHA)
    previous=json.loads(previous_bytes)
    with tempfile.TemporaryDirectory(prefix="gt403-catalog186-parent-") as tmp:
        tmp=pathlib.Path(tmp)
        for name in ("native-functions.tsv","catalog-summary.json"):
            shutil.copyfile(parent/name,tmp/name)
        historical.check_result(inputs,tmp)
        replayed=json.loads((tmp/"catalog186-transition.json").read_text())
        assert {k:v for k,v in replayed.items() if k!="integration_replay_sha256"}=={k:v for k,v in previous.items() if k!="integration_replay_sha256"}
        assert (tmp/"catalog185-transition.json").read_bytes()==pf.pinned(parent/"catalog185-transition.json",historical.PARENT_TRANSITION_SHA)
        original=pf.pinned(parent/"post185-integration-replay.json",previous["integration_replay_sha256"])
        new_replay=pf.pinned(tmp/"post185-integration-replay.json",replayed["integration_replay_sha256"])
        assert historical.pf.stable(json.loads(original))==historical.pf.stable(json.loads(new_replay))
        for name,h in (("post185-replayed-delta.tsv",historical.pf.FINAL_SHA),("post185-source-manifest.json",historical.MANIFEST_SHA)):
            content=pf.pinned(parent/name,h)
            assert pf.pinned(tmp/name,h)==content
            (result/name).write_bytes(content)
        (result/"post185-integration-replay.json").write_bytes(original)
        (result/"post185-historical-replay.json").write_bytes(new_replay)
        shutil.copyfile(tmp/"catalog186-transition.json",result/"catalog186-revalidated-transition.json")
    (result/"catalog185-transition.json").write_bytes(pf.pinned(parent/"catalog185-transition.json",historical.PARENT_TRANSITION_SHA))
    (result/"catalog186-transition.json").write_bytes(previous_bytes)
    shutil.copyfile(fresh/"verified-delta.tsv",result/"post186-replayed-delta.tsv")
    shutil.copyfile(fresh/"consolidation-preflight.json",result/"post186-integration-replay.json")
    shutil.copyfile(fresh/"source-manifest.json",result/"post186-source-manifest.json")
    audit=dict(elf_sha256=pf.ELF_SHA,parent_catalog_artifact=pf.CATALOG,parent_inventory_sha256=pf.INVENTORY_SHA,
               ledger_artifact=pf.FINAL,ledger_sha256=pf.FINAL_SHA,preflight_artifact=PREFLIGHT,preflight_summary_sha256=PREFLIGHT_SHA,
               integration_replay_sha256=pf.sha((fresh/"consolidation-preflight.json").read_bytes()),
               manifest_sha256=MANIFEST_SHA,parent_transition_sha256=PARENT_TRANSITION_SHA,
               parent_revalidated_transition_sha256=pf.sha((result/"catalog186-revalidated-transition.json").read_bytes()),defined_starts=len(defined),prior_modeled=len(old),new_modeled=len(new_modeled),
               exact_delta=len(want),new_native_compiled_cases=pf.case_count(want),independent_stages=10,pinned_source_artifacts=73,
               unchanged_catalog_rows=len(current)-len(want),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(pf.EXCLUDED),
               result_inventory_sha256=pf.sha(raw))
    (result/"catalog187-transition.json").write_text(json.dumps(audit,indent=2)+"\n")
    print(json.dumps(audit,indent=2),flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--result",type=pathlib.Path)
    a=p.parse_args()
    if a.result is not None:check_result(a.inputs,a.result)
    else:check_preflight(a.inputs)
if __name__=="__main__":main()
