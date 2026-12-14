"""Re-derive exact ELF descriptors, replay all original cases and rerun
independent C++ comparisons for the three catalog-183 follow-ups.
Only distinct previously unmodeled defined starts are promoted.
"""
import csv,hashlib,io,json,pathlib,subprocess,tempfile
from verify_game_clock_state import pinned
import ordered_tree_single_erase as erase
import avatar_pet_geometry as geometry
import ordered_tree_string_position as strings

PINS=(
    (erase,"ordered-tree-single-erase",51,32,
     "5c27341aad1cc3af2461d3f9543cd9c8fa4708fe71d888b0a1a9d2abe7ea26e3",
     "b2001342ef43654070b999c440f01b6eeb008dec892d9804bca41968395fe2a3",
     "b83094c362ad37fe712c013efceac8901e99ef3c04a146b0ea2f3cd69828a18b"),
    (geometry,"avatar-pet-geometry",3,64,
     "ae3a8ac5988169c6666ffbeaf5fa5f8900539d1e355649295431cd0af99bfad0",
     "fe970ee18c851dd7344c1e1498808624af2326a83ec33b4ef2ea69ca8ab3f192",
     "fbfb4b235652588b97824bb00f870b797c0cf13a407bef3e9976336974cd1f75"),
    (strings,"ordered-tree-string-position",24,32,
     "78d063c3b52661062f58e1e4a702537f42009b601b7eef731eaab3881e44a417",
     "9a7865c814fc7951857403f4e61cf457ea4c5105f9ab774d8526ffd37077a93d",
     "3bb04fec11baf42d20e7cbffdf3f3eb5a69e699d2fa941da33ed4ff4ce16d3f2"),
)
def canonical(x):return json.loads(json.dumps(x))
def metadata(mod,d):
    fp=mod is geometry
    if mod is erase:
        model="OrderedTreeSingleEraseModel::erase"
        objects=["bounded_initialized_valid_rb_tree","original_erase_rebalance_and_rotations",
                 "original_count_decrement","nonthrowing_typed_destroy_node_boundary_no_lifetime_or_deallocation"]
        callbacks=["synthetic_defined_destroy_node:"+hex(d["destroy"]["va"])]
    elif mod is strings:
        model="OrderedTreeStringPosition::LocateString"
        objects=["bounded_initialized_read_only_tree_and_byte_string_snapshots",
                 "original_string_length_and_pointer_arithmetic_and_tree_traversal",
                 "original_predecessor_and_conditional_successor","no_mutation_or_string_lifetime"]
        callbacks=["synthetic_import:memcmp"]
    else:
        model="AvatarPetGeometryModel::evaluate"
        objects=["finite_initialized_geometry_snapshots","original_immutable_geometry_constants",
                 "explicit_typed_world_lookup_or_item_result_no_live_world_behavior",d["model"]]
        callbacks={
            geometry.EDGE:[geometry.AVLOOK],
            geometry.SIT:[geometry.NETLOOK,geometry.ITEM],
            geometry.PET:[geometry.MAPGET,geometry.MAPLOOK],
        }[d["root"]]
        callbacks=["synthetic_defined_lookup:"+hex(v) for v in callbacks]
    return dict(model=model,conditional_global=False,conditional_objects=sorted(objects),callbacks=callbacks,
                game_state_immutable=fp,guarded_fp_semantic=fp,
                fp_domain="finite_initialized_geometry_round_to_nearest_no_exception_or_unwind" if fp else "",
                game_state_local_closure=True)

def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==erase.lift.SHA
    elf=inputs/"libgrowtopia.so";assert elf.read_bytes()==data
    t,syms=erase.lift.read_elf(data);assert t==text and syms==symbols
    baseline=inputs/"post-183-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json",erase.SUMMARY_SHA))
    assert summary["elf_sha256"]==erase.lift.SHA and summary["defined_dynamic_starts"]==48120
    assert summary["unique_modeled_dynamic_starts"]==29566
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(pinned(baseline/"native-functions.tsv",erase.INVENTORY_SHA).decode()),delimiter="\t")}
    assert sum(r["defined_symbol"]=="1" for r in rows.values())==48120
    assert sum(r["defined_symbol"]=="1" and bool(r["machine_lift"] or r["semantic_model"]) for r in rows.values())==29566
    assert canonical(rank)==json.loads(pinned(inputs/"scale-family-inspection"/"scale-family-evidence.json",strings.RANK_SHA))
    out={};reconstruction=pathlib.Path(__file__).resolve().parents[1]
    for mod,folder,count,seeds,eh,fh,vh in PINS:
        p=inputs/folder;stem=folder.replace("-","_")
        report=json.loads(pinned(p/(stem+"_evidence.json"),eh))
        fixture=pinned(p/(stem+"_fixtures.txt"),fh)
        verdict=pinned(p/"compiled-native-result.txt",vh)
        assert verdict==f"models={count} comparisons={count*seeds}\n".encode()
        assert report["elf_sha256"]==erase.lift.SHA and report["source_catalog_artifact"]==erase.CATALOG
        assert report["coverage_credit_pending_compiled_comparison"] is True
        assert not report["structural_rejections"] and not report["rejected"]
        if mod is geometry:
            assert report["game_inspection_artifact"]==geometry.GAME
            shared=geometry.derive(data,json.loads(pinned(inputs/"game-render-state-inspection"/"game-render-state-inspection.json",geometry.GAME_SHA)),rows)
            assert canonical(list(shared[0].values()))==report["bodies"]
            assert canonical(list(shared[1].values()))==report["bindings"]
            assert canonical(shared[2])==report["calls"]
            assert canonical({v:list(b) for v,b in shared[3].items()})==report["literals"]
            desc={v:dict(shared[0][v],root=v,model={geometry.EDGE:"CalculateEdgeCasesOffset",geometry.SIT:"CalculateSittingPosition",geometry.PET:"GetOwnerCenter"}[v]) for v in geometry.ROOTS}
        else:
            assert report["inspection_artifact"]==16609809024
            desc,excluded=erase.derive(elf,data,rank,rows) if mod is erase else strings.derive(data,rank,rows)
            assert not excluded
        models={m["root"]:m for m in report["models"]}
        assert len(desc)==len(models)==len(report["models"])==count and set(desc)==set(models)
        assert len(report["cases"])==count*seeds
        lines=["gt403-"+folder+"-v1"];k=0
        order=geometry.ROOTS if mod is geometry else sorted(desc)
        for v in order:
            d=desc[v];a=v+base
            assert v in symbols and v in rows and rows[v]["defined_symbol"]=="1"
            assert not rows[v]["machine_lift"] and not rows[v]["semantic_model"]
            assert names[a]==rows[v]["name"]
            assert a not in machine_rows and a not in existing and a not in out
            assert canonical(d)==models[v],(folder,hex(v),"descriptor")
            for seed in range(seeds):
                e=geometry.fixture(v,seed,shared) if mod is geometry else mod.fixture(d,seed)
                assert e["va"]==v and e["seed"]==seed
                assert canonical(e)==report["cases"][k],(folder,hex(v),seed)
                k+=1
                lines.append(" ".join(f"{n:x}" for n in e["inputs"]+e["result"]))
            out[a]=dict(metadata(mod,d),native_cases=seeds,**{"conditional_"+stem:True})
        assert fixture==("\n".join(lines)+"\n").encode(),folder
        with tempfile.TemporaryDirectory(prefix="gt403-post183-") as tmp:
            executable=pathlib.Path(tmp)/"native"
            subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror",
                            "-I",str(reconstruction/"include"),str(reconstruction/"tests"/(stem+"_native.cpp")),
                            "-o",str(executable)],check=True)
            actual=subprocess.check_output([str(executable),str(p/(stem+"_fixtures.txt")),str(count)])
            assert actual==verdict,(folder,actual,verdict)
        print(f"post183 verified {folder}: {count} roots, {count*seeds} native/compiled comparisons",flush=True)
    assert len(out)==78 and sum(r["native_cases"] for r in out.values())==2592
    return out

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description="Preflight only the new post-183 evidence before historical replay")
    parser.add_argument("--inputs",required=True,type=pathlib.Path)
    args=parser.parse_args()
    inputs=args.inputs
    data=(inputs/"libgrowtopia.so").read_bytes()
    text,symbols=erase.lift.read_elf(data)
    baseline=inputs/"post-183-baseline"
    raw=pinned(baseline/"native-functions.tsv",erase.INVENTORY_SHA)
    rows={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")}
    base=0x100000
    names={v+base:r["name"] for v,r in rows.items()}
    machine={v+base for v,r in rows.items() if r["machine_lift"]}
    existing={v+base for v,r in rows.items() if r["semantic_model"]}
    rank=json.loads(pinned(inputs/"scale-family-inspection"/"scale-family-evidence.json",strings.RANK_SHA))
    out=verify(data,text,symbols,inputs,rank,names,base,machine,existing)
    print(f"post183 preflight passed: {len(out)} distinct roots, {sum(r['native_cases'] for r in out.values())} native/compiled comparisons",flush=True)
