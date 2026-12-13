"""Re-derive, replay and independently check the two catalog-178 follow-ups."""
import csv
import hashlib
import io
import json
from verify_game_clock_state import pinned
import ordered_tree_search as ts
import background_tile_geometry as bg

PINS=(
    (ts,"ordered-tree-search",49,16609809024,
     "c8fc3ae78fa26005400c6e6ac02c0062b64d1cbe9ec09227d7b6c709fcf22721",
     "1b5c85cfa2d22b86f7392f0b93212956913d996f30e056caf03c701e29c4c8d6",
     "ddd04039a5e178f19225729f4259e089fb9997a9114667f78483e5076ae6a32a",
     "models=49 comparisons=1568"),
    (bg,"background-tile-geometry",3,16660023881,
     "fd110695dd61218ccce8edd6952dc39e7498fad6ab88b559774be3747e2499d7",
     "25e99af9cf679a4eb3aab9259f53d3fce209fa25f6528ba78d7081ade54e525f",
     "d782dbd91aa568b36514e37f7edac6c1765fa83cf8a69f4d39ae48b54608dff0",
     "96 native/compiled background and tile geometry comparisons passed"),
)

def canonical(value):
    return json.loads(json.dumps(value))

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==ts.lift.SHA
    baseline=inputs/"post-178-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",ts.SUMMARY_SHA))
    assert summary["elf_sha256"]==ts.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29074
    raw=pinned(baseline/"native-functions.tsv",ts.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29074
    game=json.loads(pinned(inputs/"game-render-state-inspection/game-render-state-inspection.json",bg.GAME_SHA))
    out={}
    for mod,folder,count,inspection,eh,fh,vh,want in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh).decode()
        assert pinned(p/"compiled-native-result.txt",vh).decode().strip()==want
        assert report["elf_sha256"]==ts.lift.SHA and report["source_catalog_artifact"]==ts.CATALOG
        assert report["inspection_artifact"]==inspection and report["coverage_credit_pending_compiled_comparison"] is True
        if mod is ts:
            desc,excluded=ts.derive(data,rank,rows)
            assert not report["rejected"]
            old=report["structural_rejections"]
            assert [(e["va"],e["name"]) for e in excluded]==[(e["va"],e["name"]) for e in old]
            assert {e["va"] for e in excluded}=={0x1591128,0x15e2898}
            assert all(e["diagnostic"].strip().endswith("AssertionError") for e in excluded+old)
        else:
            desc=bg.derive(data,rows,game)
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*32
        lines=["gt403-"+folder+"-v1"];k=0
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in rows and rows[va]["defined_symbol"]=="1"
            assert not rows[va]["machine_lift"] and not rows[va]["semantic_model"]
            assert names[a]==rows[va]["name"]
            assert a not in machine_rows and a not in existing and a not in out
            assert canonical(d)==models[va],(folder,hex(va),"descriptor")
            for seed in range(32):
                e=mod.replay(d,seed)
                assert e["va"]==va and e["seed"]==seed
                assert canonical(e)==report["cases"][k],(folder,hex(va),seed)
                k+=1
                lines.append(" ".join(f"{v:x}" for v in e["inputs"]+e["result"]))
            if mod is ts:
                meta=dict(model="OrderedTreeSearchModel::Search",conditional_global=False,
                    conditional_objects=["bounded_initialized_acyclic_tree","opaque_key_strict_ordering","read_only_search","synthetic_defined_comparator_not_actual_key_semantics"],
                    callbacks=["synthetic_defined_compare:"+hex(d["compare"])],game_state_immutable=False,
                    guarded_fp_semantic=False,fp_domain="")
            else:
                meta=dict(model="BackgroundTileGeometry::"+("Tile" if d["kind"] else "Parallax"),
                    conditional_global=True,conditional_objects=["initialized_app_singleton","bounded_initialized_geometry","finite_binary32","bounded_tile_map" if d["kind"] else "bounded_parallax_object"],
                    callbacks=[],game_state_immutable=True,guarded_fp_semantic=True,fp_domain="finite binary32; default FPCR; guarded normal path")
            out[a]=dict(meta,game_state_local_closure=True,native_cases=32,**{"conditional_"+stem:True})
        assert fixture=="\n".join(lines)+"\n",folder
    assert len(out)==52 and sum(r["native_cases"] for r in out.values())==1664
    return out
