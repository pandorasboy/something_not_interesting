"""Re-derive, replay and independently check the two catalog-180 follow-ups."""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import deque_map_capacity as dq
import vector_spare_append as va

PINS=(
    (dq,"deque-map-capacity",32,16609809024,
     "f0f8cd99cb576ce5e34b472fb245fbc3d17b229b67f8034a303e284bc3ec7186",
     "dca12b8daae3d8d406d353a13534933db931e057aef3ef9dface6b7df8babcb0",
     "2dcad7a3cfaa787d100f43c2b0df1ad3a3b9be4c7d32bd8f2d32557bf7d01a7b",
     "models=32 comparisons=1024"),
    (va,"vector-spare-append",106,16691310001,
     "e7295d1e33ecf2b8ac6ff03f81353b814ddfa8ff34fde07d17d47f2bebaebc96",
     "f1fa7824dab326868978295cd7f5e5094ecec0d691f46bd3f0dab5923eae9a55",
     "e658bb402ad28668f31230cfd528319138abee653bf0f945a439d7fde08e6a6d",
     "models=106 comparisons=3392"),
)

def canonical(value):
    return json.loads(json.dumps(value))

def metadata(mod,d):
    if mod is dq:
        model="DequeMapCapacity::Recenter"
        objects=["bounded_initialized_deque_map","in_place_recenter_or_synthetic_new_map","exact_original_iterator_node_setup","no_actual_allocation_or_element_lifetime"]
        callbacks=sorted(set("synthetic_defined_map_boundary:"+hex(e["body"]["va"]) for _,e in d["boundaries"]))
    else:
        assert mod is va
        model="VectorSpareAppend::Append"
        objects=["initialized_disjoint_vector_snapshot","spare_capacity_only","synthetic_construction_result_not_actual_element_copy","no_capacity_growth_or_lifetime"]
        callbacks=["synthetic_defined_construct:"+hex(d["predicate"])]
    return dict(model=model,conditional_global=False,conditional_objects=sorted(objects),callbacks=callbacks,
                game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",game_state_local_closure=True)

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==dq.lift.SHA
    baseline=inputs/"post-180-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",dq.SUMMARY_SHA))
    assert summary["elf_sha256"]==dq.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29235
    raw=pinned(baseline/"native-functions.tsv",dq.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29235
    inspection=json.loads(pinned(inputs/"vector-append-inspection/vector-append-inspection.json",va.INSPECT_SHA))
    out={};events=0
    for mod,folder,count,source,eh,fh,vh,want in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh).decode()
        assert pinned(p/"compiled-native-result.txt",vh).decode().strip()==want
        assert report["elf_sha256"]==dq.lift.SHA and report["source_catalog_artifact"]==dq.CATALOG
        assert report["inspection_artifact"]==source and report["coverage_credit_pending_compiled_comparison"] is True
        desc,excluded=mod.derive(data,rank if mod is dq else inspection,rows)
        assert not excluded and not report["structural_rejections"] and not report["rejected"]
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
    assert len(out)==138 and sum(r["native_cases"] for r in out.values())==4416 and events==4832
    return out
