"""Re-derive, replay and independently check the two catalog-181 follow-ups."""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import deque_node_lifecycle as dq
import iterator_compaction as ic

PINS=(
    (dq,"deque-node-lifecycle",70,
     "0fe8d3a921048ec67ce87fbaeb4d2606292c75af852dceb7ab8a66e0abe043f4",
     "edc754055b62bccabb31664dff251f4629327ecb3106e9bed16e111c43cbd0e7",
     "6b9a3530250953d3f6b5cf4444645f83bf3cc8a3824a945bc97cd93fa5a490d0",
     "models=70 comparisons=2240"),
    (ic,"iterator-compaction",18,
     "71b6e708eb00bdf636da3cf2433c6ae1350fa26b196bae6d1636142fdf104e87",
     "4e18a8c5c477765a3b3373f7a55be3799c4e08bc768dfe41682584898dd7be21",
     "a7a8dbf0ecbe2432eeba909168b1a9a28884255e9aba98ba5b3c36ada6d8db9e",
     "models=18 comparisons=576"),
)
EXCLUDED={0x1641740,0x167d2d4,0x1687970,0x168dbd4,0x168f4c8,0x16907b8,0x1692b0c,0x1694b60,0x169597c,0x1696d4c}

def canonical(value):
    return json.loads(json.dumps(value))

def metadata(mod,d):
    if mod is dq:
        model="DequeNodeLifecycle::Apply"
        objects=["bounded_initialized_deque_map","nonthrowing_synthetic_allocator_boundary","original_node_traversal_and_map_allocator_adapter","no_actual_allocation_or_element_lifetime"]
        callbacks=sorted(set("synthetic_defined_allocator:"+hex(e["body"]["va"]) for _,e in d["boundaries"]))
    else:
        assert mod is ic
        model="IteratorCompaction::Compact"
        objects=["bounded_initialized_iterator_range","original_search_and_compaction_control_flow","synthetic_predicate_and_assignment_snapshot","no_actual_element_assignment_erase_or_lifetime"]
        callbacks=["synthetic_defined_predicate:"+hex(d["predicate"]),"synthetic_defined_assignment:"+hex(d["assignment"])]
    return dict(model=model,conditional_global=False,conditional_objects=sorted(objects),callbacks=callbacks,
                game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",game_state_local_closure=True)

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==dq.lift.SHA
    baseline=inputs/"post-181-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",dq.SUMMARY_SHA))
    assert summary["elf_sha256"]==dq.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29373
    raw=pinned(baseline/"native-functions.tsv",dq.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29373
    out={};events=0
    for mod,folder,count,eh,fh,vh,want in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh).decode()
        assert pinned(p/"compiled-native-result.txt",vh).decode().strip()==want
        assert report["elf_sha256"]==dq.lift.SHA and report["source_catalog_artifact"]==dq.CATALOG
        assert report["inspection_artifact"]==16609809024 and report["coverage_credit_pending_compiled_comparison"] is True
        desc,excluded=mod.derive(data,rank,rows)
        assert not report["rejected"]
        historical=report["structural_rejections"]
        assert [(e["va"],e["name"]) for e in excluded]==[(e["va"],e["name"]) for e in historical]
        assert {e["va"] for e in excluded}==(EXCLUDED if mod is dq else set())
        assert all(e["diagnostic"].strip().endswith("AssertionError") for e in excluded+historical)
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*32
        lines=["gt403-"+folder+"-v1"];k=0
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
            out[a]=dict(metadata(mod,d),native_cases=32,**{"conditional_"+stem:True})
        assert fixture=="\n".join(lines)+"\n",folder
    assert len(out)==88 and sum(r["native_cases"] for r in out.values())==2816 and events==7904
    return out
