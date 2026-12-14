"""Re-derive, replay and independently check four catalog-182 follow-ups."""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import ordered_tree_position as pos
import deque_node_variants as dq
import ordered_tree_hint as hint
import ordered_tree_insert_forward as forward

PINS=(
    (pos,"ordered-tree-position",27,
     "03e93c404f4446340c920cc565c81b2e858584c9756568e81203203c4c2fefdf",
     "219c5907f80c96d9cfd68af6f1c14395ef22f306b4b7ca6ad2db5f852720fe48",
     "5da796941ef5074907db2f63fb3a5dedcd2d657062560577a8baec11a8eb8e4d",
     "models=27 comparisons=864"),
    (dq,"deque-node-variants",10,
     "6367fd259a2a427e8720365928d6f3fd0015f54c85fdf695512d6a1afcdae989",
     "7e6098a4c2785372d72b035fbb6b1ad407e1ef9cc517c8128c2e0bb98bafa78a",
     "1d47a55b29a6fd003368d7ac046dc212b6bb6cce56f9d3404bbae06e06a66a32",
     "models=10 comparisons=320"),
    (hint,"ordered-tree-hint",23,
     "3cb84c5ee38d72ab4f49ddda6ea412b2cee1f635f9d9c1e42b6a940cb32f4e7e",
     "6105da51fc288ec1c50cac666cbcd9b45005823c203f5ee8162697f530d48243",
     "ae0c5cebc18b3f4d3830f814fccd8df8359e81e4e0659473d2a48cf6e655ee98",
     "models=23 comparisons=736"),
    (forward,"ordered-tree-insert-forward",45,
     "037c36398cdca5699a1e580d8f520e0db67b642ed92a202d653332c152a1f498",
     "650add1d2fae0580ab6abb80862dbca32b85e30d732396662e85683a8341bcfe",
     "210023212cdd59d6fbb5088ace79810507510d7308710fb8fcab1ceb6285444d",
     "models=45 comparisons=1440"),
)
def canonical(value):
    return json.loads(json.dumps(value))

def metadata(mod,d):
    if mod is dq:
        model="DequeNodeLifecycle::Apply"
        objects=["bounded_initialized_deque_map","nonthrowing_synthetic_allocator_boundary","original_node_traversal","previously_verified_alternate_allocator_body_and_stride","no_actual_allocation_or_element_lifetime"]
        callbacks=sorted(set("synthetic_defined_allocator:"+hex(e["body"]["va"]) for _,e in d["boundaries"]))
    else:
        model={pos:"OrderedTreePosition::Locate",hint:"OrderedTreeHint::LocateHint",forward:"OrderedTreeInsertForward::Apply"}[mod]
        objects=["bounded_initialized_ordered_tree","original_tree_position_search_and_predecessor","synthetic_strict_order_comparator_not_actual_key_semantics"]
        if mod in (hint,forward):objects+=["original_hint_fallback_and_successor"]
        callbacks=["synthetic_defined_comparator:"+hex(d["compare"])]
        if mod is forward:
            objects+=["conditional_insert_output_pointer_and_receiver_node_snapshots","no_actual_insertion_rebalancing_or_lifetime"]
            callbacks+=["synthetic_defined_insert:"+hex(d["insert"])]
        else:objects+=["read_only_tree_position_lookup_no_insertion"]
    return dict(model=model,conditional_global=False,conditional_objects=sorted(objects),callbacks=callbacks,
                game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",game_state_local_closure=True)

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==pos.lift.SHA
    baseline=inputs/"post-182-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",pos.SUMMARY_SHA))
    assert summary["elf_sha256"]==pos.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29461
    raw=pinned(baseline/"native-functions.tsv",pos.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29461
    proofs=dq.load_allocators(inputs)
    out={};events=0;insert_events=0
    for mod,folder,count,eh,fh,vh,want in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh).decode()
        assert pinned(p/"compiled-native-result.txt",vh).decode().strip()==want
        assert report["elf_sha256"]==pos.lift.SHA and report["source_catalog_artifact"]==pos.CATALOG
        assert report["inspection_artifact"]==16609809024 and report["coverage_credit_pending_compiled_comparison"] is True
        desc,excluded=mod.derive(data,rank,rows,proofs) if mod is dq else mod.derive(data,rank,rows)
        assert not excluded and not report["structural_rejections"] and not report["rejected"]
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*32
        lines=["gt403-"+("deque-node-lifecycle" if mod is dq else folder)+"-v1"];k=0
        for v,d in sorted(desc.items()):
            a=v+base
            assert v in symbols and v in rows and rows[v]["defined_symbol"]=="1"
            assert not rows[v]["machine_lift"] and not rows[v]["semantic_model"]
            assert names[a]==rows[v]["name"]
            assert a not in machine_rows and a not in existing and a not in out
            assert canonical(d)==models[v],(folder,hex(v),"descriptor")
            for seed in range(32):
                e=mod.replay(d,seed)
                assert e["va"]==v and e["seed"]==seed
                assert canonical(e)==report["cases"][k],(folder,hex(v),seed)
                k+=1
                lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
                events+=len(e["events"])
                insert_events+=len(e.get("insert_events",[]))
            out[a]=dict(metadata(mod,d),native_cases=32,**{"conditional_"+stem:True})
        assert fixture=="\n".join(lines)+"\n",folder
    assert len(out)==105 and sum(r["native_cases"] for r in out.values())==3360 and events==9818 and insert_events==1080
    return out
