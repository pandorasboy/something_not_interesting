"""Consolidate independently tested parameterized avatars, job destructors, clones and vector copies."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import avatar_parameterized as ap
import avatar_tree_construction as av
import avatar_transform as at
import game_render_state_models as gm
import http_default_construction as hd
import job_destructor_forwarding as jd
import tree_clone_bulk as tr
import vector_copy_bulk as vc
import vector_range_erase as vr
import trivial_copy_forwarders as tc

BATCHES=(
    ("avatar-parameterized",ap,2,32,0,"e794d5c33eb923833f4857b9808e0aaa971c6b0e3dd3df3f55d224cf5f095919","efdfd40b89fe1ae4834cbe0746ab96546dbc21aa034a16c6a467774c596112cf","061debbc0e33e3763282a6fa46f119872e5e8849ff2c7fa1f7a9ebefd4c15719"),
    ("job-destructor-forwarding",jd,86,16,11,"5111c4ba9f8972c79ca0da07c8ac2a6b9c04a2b4496bc5c77785da4fcb699871","b770237dd4458db41fc6ae992e14e7a11d41d57bed15880bb38f0e409983897a","aa9ac698c3fb059c9b24e303e1190c77302a7b9d57a113045714d6f77834469d"),
    ("tree-clone-bulk",tr,25,16,0,"5e92f709cb4bb38dda97aef520508c7d461e3293a62bd5de05715a674d6c8f12","f9f8416f68431495390eedbcf6842c914f27465b19fa8c44f37c51625d87c64c","cf3de5437c554ed5ef171a30d4dbf1214a2ca97a5fdfa79c5287b1e7cec3b71a"),
    ("vector-copy-bulk",vc,107,16,0,"20c2b9c96ab9826b0bd9556ef3728192e4ada9f2948aef6049dcc3e8b2205731","1842fd23bf2a6b0d0d03900ba15e32d3ac28e5c10c5af2374a965f7940a73988","87dac3572be78dec55112c7174ebcb2ec9680c7a682eec028cbaccf3ea01b8a6"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==jd.lift.SHA
    current=jd.latest(inputs/"post-tree-tracked-baseline")
    tracked=json.loads(pinned(inputs/"tracked-job-avatar-inspection/tracked-job-avatar-inspection.json",jd.INS_SHA))
    old=vr.latest(inputs/"post-bulk-scale-baseline")
    create=json.loads(pinned(inputs/"tree-create-bulk/tree-create-bulk-evidence.json",tr.CREATE_SHA))
    game=json.loads(pinned(inputs/"game-render-state-inspection/game-render-state-inspection.json",gm.INSPECT_SHA))
    tree=json.loads(pinned(inputs/"avatar-transform/avatar-rb-tree-inspection.json",av.TREE_SHA))
    avatar=json.loads(pinned(inputs/"avatar-tree-construction/avatar-tree-construction-evidence.json",ap.PRIOR_SHA))
    out={}
    for folder,mod,count,cases,excluded_count,eh,fh,vh in BATCHES:
        path=inputs/folder
        report=json.loads(pinned(path/(folder+"-evidence.json"),eh))
        fixture_text=pinned(path/(folder+"-fixtures.txt"),fh).decode()
        assert pinned(path/"compiled-native-result.txt",vh).decode().strip()==f"models={count} comparisons={count*cases}"
        assert report["elf_sha256"]==jd.lift.SHA and report["source_catalog_artifact"]==jd.CATALOG
        assert report["coverage_credit"]==0 and report["native_cases"]==count*cases and not report["rejected"]
        if mod is ap:
            assert report["game_inspection_artifact"]==16660023881 and report["tracked_artifact"]==16671392390 and report["previous_artifact"]==16663447888
            desc,raw,rows,shared=ap.derive(inputs/"libgrowtopia.so",data,rank,hd.current170(inputs/"post-http-baseline"),at.latest(inputs/"post-avatar-baseline"),game,tree,tracked,avatar)
            assert canonical(shared)==report["common"]
            excluded=[]
        else:
            assert report["inspection_artifact"]==tc.af.INSPECTION
            if mod is jd:
                assert report["tracked_artifact"]==16671392390
                desc,rows,raw,excluded=jd.derive(data,rank,current,tracked)
            elif mod is tr:
                assert report["create_artifact"]==16668967391
                desc,rows,raw,excluded=tr.derive(data,rank,current,create,old)
            else:desc,rows,raw,excluded=vc.derive(data,rank,current)
        assert len(excluded)==excluded_count and canonical(excluded)==report["structural_rejections"]
        models={m["va"]:m for m in report["models"]}
        assert len(models)==len(report["models"])==len(desc)==count and set(models)==set(desc)
        lines=["gt403-"+folder+"-v1"]
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in current and current[va]["defined_symbol"]=="1"
            assert not current[va]["machine_lift"] and not current[va]["semantic_model"]
            assert a not in existing and a not in machine_rows and a not in out
            m=models[va];k=d["kind"]
            assert m["name"]==rows[va]["name"]==names[a]
            assert m["size"]==len(raw[va]) and m["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()
            assert m["words"]==[f"{v:08x}" for v, in struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==m["descriptor"] and m["native_cases"]==cases and len(m["case_evidence"])==cases
            for seed in range(cases):
                vals,e=mod.fixture(va,d,seed,raw,shared) if mod is ap else mod.fixture(va,d,seed,raw)
                assert canonical(e)==m["case_evidence"][seed],(folder,hex(va),seed)
                lines.append(" ".join(f"{v:x}" for v in vals))
            if mod is ap:
                model="AvatarParameterizedModel::"+("Avatar" if k==1 else "Generic")
                objects=["exact_immutable_nine_pair_initializer","original_FDE_RB_tree_rebalance","initialized_app_and_item_vector_bounds","signed_item_ID_bounds_lookup","successful_bounded_malloc","no_item_content_rendering_or_lifetime"]
                callbacks=["synthetic_import:malloc"]
            elif mod is jd:
                model="JobDestructorForwardingModel::"+("AutoPtr","Facade","HttpResult","Job","DerivedJob")[k]
                objects=["normal_return_only","exact_member_offsets_and_primary_vptr_stores","concrete_D0_dispatch_if_nonnull","synthetic_nonmutating_typed_destructor_boundaries","no_actual_teardown_release_or_unwind"]
                cs=d.get("facade",[])+d.get("http",[])
                if k>=3:cs=cs+[d["job_calls"][4]]
                if k==4 and not d["derived_auto"]:cs=cs+[d["derived_calls"][0]]
                callbacks=["synthetic_defined_destructor:"+hex(c["rec"]["target_va"]) for c in cs]
                autos=[d["auto"][d["index"]]] if k==0 else d["auto"] if k>=3 else []
                callbacks+=["synthetic_virtual_D0:"+hex(x["target"]) for x in autos]
            elif mod is tr:
                model="TreeCloneBulkModel::Clone"
                objects=["initialized_source_node","original_value_pointer_create_color_and_child_reset","successful_bounded_allocation","no_ownership_or_unwind"]
                callbacks=["synthetic_defined_allocate:"+hex(d["allocation"]["rec"]["target_va"])]
                if d["copy"]:
                    objects.append("synthetic_nontrivial_copy_snapshot")
                    callbacks.append("synthetic_defined_copy:"+hex(d["copy"]["rec"]["target_va"]))
                else:objects.append("original_trivial_copy")
            else:
                model="VectorCopyBulkModel::"+("Copy","Base","Storage","Impl")[k]
                objects=["initialized_bounded_source_vector_and_separate_destination","original_storage_base_and_iterator_operations","exact_typed_allocation_boundary_success_or_zero","no_actual_allocator_ownership_or_unwind"]
                callbacks=[]
                if k!=3:callbacks.append("synthetic_defined_allocate:"+hex(d["allocate"]["rec"]["target_va"]))
                if k==0:
                    objects.append("synthetic_uninitialized_copy_snapshot_not_actual_nontrivial_copy")
                    callbacks.append("synthetic_defined_copy:"+hex(d["copy"]["rec"]["target_va"]))
            assert m["model"]==model
            out[a]=dict(model=model,native_cases=cases,game_state_local_closure=True,conditional_global=mod is ap or mod is jd and k!=1,conditional_objects=sorted(objects),game_state_immutable=mod is ap,guarded_fp_semantic=False,fp_domain="",callbacks=sorted(set(callbacks)),**{"conditional_"+folder.replace("-","_"):True})
        assert fixture_text=="\n".join(lines)+"\n",folder
    assert len(out)==220 and sum(r["native_cases"] for r in out.values())==3552
    return out
