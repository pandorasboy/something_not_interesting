"""Consolidate three bounded game batches, retaining exact fixture and closure provenance."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import game_render_state_models as gm
import avatar_transform as at
import avatar_tree_construction as tr
import http_default_construction as hd

BATCHES=(
    ("game-render-state-models",gm,4,16,16640118330,"1037665651097bcfacdf244420f4c15fb502f9d9a15b3baadb6439f1577d6252","de6132a91130e30beeeacf6b54c97f6d0c5460e461d447b7f217f382a5eefda1","6bec2d9ee53a44b94ee8c9069473c563bd51033998ff0a8f814b069d0b8258ad","models=4 comparisons=64"),
    ("avatar-transform",at,2,32,16661917502,"4ad09bdf16613f4ac7b7381b3c51ab09717bba36f2c6553b50fec1c79b4b791a","bd0b1cf61f91c2004272bfcf62b9c892f0d3af26bc49ec0e815fd00d2f316fc5","2a7fc821c3b70bc69f297fb892e437cbd375d318f69772d44d18caa2c23c2796","verified 2 avatar transform models, 64 native/C++ comparisons"),
    ("avatar-tree-construction",tr,3,32,16661917502,"e1603577db0e0629223652dcbf53ec61da1ff16741fd86e86c2bbcaeded28b77","12be9057226c13b94a95395859033e89e0480812ca5c321bbf2d2547603803a7","de26b5fc357a4ab2733db69dcabad1d92053b7b2993e99b407ae62da23e8b3e6","verified 3 avatar tree constructors, 96 native/C++ comparisons"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==gm.mc.lift.SHA
    prior=hd.current170(inputs/"post-http-baseline")
    current=at.latest(inputs/"post-avatar-baseline")
    inspection=json.loads(pinned(inputs/"game-render-state-inspection"/"game-render-state-inspection.json",gm.INSPECT_SHA))
    tree=json.loads(pinned(inputs/"avatar-transform"/"avatar-rb-tree-inspection.json",tr.TREE_SHA))
    out={}
    for folder,mod,count,cases,baseline,eh,fh,vh,verdict in BATCHES:
        path=inputs/folder
        report=json.loads(pinned(path/(folder+"-evidence.json"),eh))
        fixture_text=pinned(path/(folder+"-fixtures.txt"),fh).decode()
        assert pinned(path/"compiled-native-result.txt",vh).decode().strip()==verdict
        assert report["elf_sha256"]==gm.mc.lift.SHA and report["source_catalog_artifact"]==baseline
        assert report["game_inspection_artifact"]==16660023881 and report["coverage_credit"]==0
        assert report["native_cases"]==count*cases and not report["rejected"] and not report["structural_rejections"]
        if mod is gm:
            desc,raw,rows,shared=mod.derive(data,rank,prior,inspection)
        elif mod is at:
            desc,raw,rows,shared=mod.derive(data,rank,prior,current,inspection)
            assert canonical(at.tree_inspection(inputs/"libgrowtopia.so",data,inspection))==tree
        else:
            assert report["transform_artifact"]==16663711577
            desc,raw,rows,shared=mod.derive(inputs/"libgrowtopia.so",data,rank,prior,current,inspection,tree)
        assert canonical(shared)==report["common"]
        models={m["va"]:m for m in report["models"]}
        assert len(models)==len(report["models"])==len(desc)==count and set(models)==set(desc)
        lines=["gt403-"+folder+"-v1"]
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in current and a not in existing and a not in machine_rows and a not in out
            m=models[va]; k=d["kind"]
            assert m["name"]==rows[va]["name"]==names[a]
            assert m["size"]==len(raw[va]) and m["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()
            assert m["words"]==rows[va]["words"]==[f"{v:08x}" for v, in struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==m["descriptor"] and m["native_cases"]==cases
            assert len(m["case_evidence"])==cases
            for seed in range(cases):
                vals,e=mod.fixture(va,d,seed,raw,shared)
                assert canonical(e)==m["case_evidence"][seed],(folder,hex(va),seed)
                lines.append(" ".join(f"{v:x}" for v in vals))
            if mod is gm:
                objects=["finite_ordered_limits","axis_enable_flags"] if k==3 else ["initialized_writable_guard","nonnull_bounded_particle_pool","valid_emitter_index"]
                callbacks=[]
                fp=k==3
                immutable=False
                global_binding=k!=3
                model="GameRenderStateModel::"+("GetParticles","AreParticlesActive","AreParticlesOn","PositionLimitCheck")[k]
            elif mod is at:
                objects=["initialized_tls_guard","disjoint_initialized_arguments_and_x8_result","finite_binary32_normal_path"]
                callbacks=[]
                fp=True
                immutable=False
                global_binding=False
                model="AvatarTransformModel::"+("GetWorldTransform","GetLocalScale")[k]
            else:
                objects=["successful_bounded_40_byte_node_allocations","initialized_disjoint_receiver_and_node_regions","no_unwind"]
                if k:objects+=["exact_immutable_nine_pair_initializer","concrete_GLOB_DAT_vptr_binding"]
                callbacks=["synthetic_import:malloc"]
                fp=False
                immutable=bool(k)
                global_binding=bool(k)
                model="AvatarTreeConstructionModel::"+("Map","Avatar","Generic")[k]
            assert m["model"]==model
            out[a]=dict(model=model,native_cases=cases,game_state_local_closure=True,conditional_global=global_binding,conditional_objects=sorted(objects),game_state_immutable=immutable,guarded_fp_semantic=fp,fp_domain="finite binary32; default FPCR; guarded normal path" if fp else "",callbacks=callbacks,**{"conditional_"+folder.replace("-","_"):True})
        assert fixture_text=="\n".join(lines)+"\n",folder
    assert len(out)==9 and sum(r["native_cases"] for r in out.values())==224
    return out
