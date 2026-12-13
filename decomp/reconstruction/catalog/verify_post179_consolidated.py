"""Re-derive, replay and independently check the four catalog-179 follow-ups."""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import iterator_predicate_search as ips
import iterator_equality_adapter as iea
import iterator_unary_adapter as iua
import render_snapshot_adapters as rs

PINS=(
    (ips,"iterator-predicate-search",72,32,16609809024,
     "5985a4ef9f401a089580b7fe043c58f28c48ddd04262c51dba19f2cde449dbe6",
     "84dd41efe2d8ea853702f9b46034b562287b08a308c6cac1c6b5b0c1b8474716",
     "895bb684335293401644168573549cfbfc934a089481269a321ada1fc1a3e1ab",
     "models=72 comparisons=2304"),
    (iea,"iterator-equality-adapter",18,32,16609809024,
     "b6faa8c9c3a7e199fa944d6b7291758b71f5a2a0b7c5ce75c5439c7d1b783f17",
     "5f914f9ec01cb1256690bbb36c76bb3b69e51e479756c35d325b0d29b66a5417",
     "a7a8dbf0ecbe2432eeba909168b1a9a28884255e9aba98ba5b3c36ada6d8db9e",
     "models=18 comparisons=576"),
    (iua,"iterator-unary-adapter",17,32,16609809024,
     "2fd77df4037eece2d539bceee8e2988bd825ea6e09f2bae1ab884bcf29fec634",
     "5fcfee3433bc6bb610473578e41d9a3bafcc4f980d17c2a85b8f80c6fa43005a",
     "907a78006c6e8a5fddf5b9741b7cf8c79836301995bd238903620df5286e853e",
     "models=17 comparisons=544"),
    (rs,"render-snapshot-adapters",2,64,16660023881,
     "42c0bdaca9be75d90276c6ed3bb82c14907257433ba3dc79fa63ddf701ab9f2a",
     "9b3c36037d74a3967aa9bd2a4bfb2070afba9ae2d7c0537d9831a86a8ecfc715",
     "023036ab8cd0354b0756b34f3b0b2ebd52a1fd6c0ef7d6c26427ea0f1d01909f",
     "128 native/compiled render snapshot adapter comparisons passed"),
)

def canonical(value):
    return json.loads(json.dumps(value))

def metadata(mod,d):
    callbacks=[]
    if mod is ips:
        model="IteratorPredicateSearch::Find"
        objects=["bounded_initialized_iterator_range","read_only_search","synthetic_defined_predicate_not_actual_cache_or_key_semantics"]
        callbacks=["synthetic_defined_predicate:"+hex(d["predicate"])]
    elif mod is iea:
        model="IteratorEqualityAdapter::Compare"
        objects=["initialized_iterator_and_opaque_key","read_only_argument_forwarding","synthetic_equality_not_actual_key_semantics"]
        callbacks=["synthetic_defined_equality:"+hex(d["predicate"])]
    elif mod is iua:
        model="IteratorUnaryAdapter::Apply"
        objects=["initialized_iterator","read_only_argument_forwarding","single_fixture_bound_typed_target_not_actual_cache_validity"]
        callbacks=["synthetic_fixture_bound_unary:"+hex(d["predicate"])]
    else:
        assert mod is rs
        if d["kind"]:
            model="RenderSnapshotAdapters::Append"
            objects=["preallocated_pointer_vector","spare_capacity_only","opaque_pointer_payload","no_growth_allocation_or_lifetime"]
        else:
            model="RenderSnapshotAdapters::Classify"
            objects=["initialized_render_snapshot","optional_initialized_clothing_snapshot","read_only_render_classification"]
    return dict(model=model,conditional_global=False,conditional_objects=sorted(objects),callbacks=callbacks,
                game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",game_state_local_closure=True)

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==ips.lift.SHA
    baseline=inputs/"post-179-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",ips.SUMMARY_SHA))
    assert summary["elf_sha256"]==ips.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29126
    raw=pinned(baseline/"native-functions.tsv",ips.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29126
    game=json.loads(pinned(inputs/"game-render-state-inspection/game-render-state-inspection.json",rs.GAME_SHA))
    out={};events=0
    for mod,folder,count,cases,inspection,eh,fh,vh,want in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh).decode()
        assert pinned(p/"compiled-native-result.txt",vh).decode().strip()==want
        assert report["elf_sha256"]==ips.lift.SHA and report["source_catalog_artifact"]==ips.CATALOG
        assert report["inspection_artifact"]==inspection and report["coverage_credit_pending_compiled_comparison"] is True
        if mod is rs:
            desc=rs.derive(data,rows,game)
        else:
            desc,excluded=mod.derive(data,rank,rows)
            assert not excluded and not report["structural_rejections"] and not report["rejected"]
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*cases
        lines=["gt403-"+folder+"-v1"];k=0
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in rows and rows[va]["defined_symbol"]=="1"
            assert not rows[va]["machine_lift"] and not rows[va]["semantic_model"]
            assert names[a]==rows[va]["name"]
            assert a not in machine_rows and a not in existing and a not in out
            assert canonical(d)==models[va],(folder,hex(va),"descriptor")
            for seed in range(cases):
                e=mod.replay(d,seed)
                assert e["va"]==va and e["seed"]==seed
                assert canonical(e)==report["cases"][k],(folder,hex(va),seed)
                k+=1
                lines.append(" ".join(f"{v:x}" for v in e["inputs"]+e["result"]))
                events+=len(e.get("events",[]))
            out[a]=dict(metadata(mod,d),native_cases=cases,**{"conditional_"+stem:True})
        assert fixture=="\n".join(lines)+"\n",folder
    assert len(out)==109 and sum(r["native_cases"] for r in out.values())==3552 and events==11488
    return out
