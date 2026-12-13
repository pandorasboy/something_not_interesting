"""Exact tree operations and tracked-slot constructor closure; no duplicate credit."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import tree_clear_bulk as cl
import tree_direct_erase as de
import tree_insert_bulk as ti
import boost_tracked_slot as bs
import vector_range_erase as vr
import iterator_copy_bulk as ib
import trivial_copy_forwarders as tc

BATCHES=(
    ("tree-clear-bulk",cl,31,1,"20d459c5626ba4a66cdd2498b715652eb436adb3cf53803f332f98bd8030cca7","7394174c8c4f43cfce1f27f59de4927eb11bbc7af23958704829d0e4a0539427","d68b02df0e76edab5e417ec9787919c25e436b42185d5b09b5ad8fe1682b8011"),
    ("tree-direct-erase",de,26,0,"63d9293a0eb2a47fe3a74be4cbcc201bcd96629c000dae694ca49733a9f3c437","2732b6d2a98a137a0721ecdc12fa067cc16d4c1031bd1aabf3cb385866d56388","3c93fb9d3d38aa7e463a901fd913fe401efb4bad14460135d454c8f4ed864443"),
    ("tree-insert-bulk",ti,24,36,"580f0ae9efdc8032fd0ab04cb97a91d6831920bd3bb3d063af9384c067627a98","faeaa38556e5d2dbb3fc33408344e9736f5bbb0fd8a7e93db4691ae1bb745643","992c9cdbf40ca4ebd41cd70a4f2edfe51537bb4c737f43d424188727e6c68671"),
    ("boost-tracked-slot",bs,78,0,"e89f26e09f691f35f8d75babbfecc610ea3ba688608d82f84e27f365bbae45f5","4779de66831fc09fb37b61ba1203a8bd63da6909ef3c5dc00458f626ab867ba9","eeaba7a6b3fe2de2e2cf256f442e74828520e77fb9af0b0a5c7cd76e98fedd19"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==vr.lift.SHA
    current=cl.latest(inputs/"post-erase-create-baseline")
    old=vr.latest(inputs/"post-bulk-scale-baseline")
    erase=json.loads(pinned(inputs/"tree-erase-bulk/tree-erase-bulk-evidence.json",cl.ERASE_SHA))
    create=json.loads(pinned(inputs/"tree-create-bulk/tree-create-bulk-evidence.json",ti.CREATE_SHA))
    avatar=json.loads(pinned(inputs/"avatar-tree-construction/avatar-tree-construction-evidence.json",ti.AVATAR_SHA))
    assignment=json.loads(pinned(inputs/"boost-inline-assignment/boost-inline-assignment-evidence.json",bs.PRIOR_SHA))
    tracked=json.loads(pinned(inputs/"tracked-job-avatar-inspection/tracked-job-avatar-inspection.json",bs.INS_SHA))
    out={}
    for folder,mod,count,excluded_count,eh,fh,vh in BATCHES:
        path=inputs/folder
        report=json.loads(pinned(path/(folder+"-evidence.json"),eh))
        fixture_text=pinned(path/(folder+"-fixtures.txt"),fh).decode()
        assert pinned(path/"compiled-native-result.txt",vh).decode().strip()==f"models={count} comparisons={count*16}"
        assert report["elf_sha256"]==vr.lift.SHA and report["source_catalog_artifact"]==cl.CATALOG
        assert report["inspection_artifact"]==tc.af.INSPECTION and report["coverage_credit"]==0
        assert report["native_cases"]==count*16 and not report["rejected"]
        if mod is cl:
            assert report["erase_artifact"]==16668289600
            desc,rows,raw,excluded=mod.derive(data,rank,current,erase,old)
        elif mod is de:
            desc,rows,raw,excluded=mod.derive(data,rank,current)
        elif mod is ti:
            assert report["create_artifact"]==16668967391 and report["avatar_artifact"]==16663447888
            desc,rows,raw,excluded=mod.derive(inputs/"libgrowtopia.so",data,rank,current,create,old,avatar)
        else:
            assert report["tracked_artifact"]==16671392390 and report["assignment_artifact"]==16666750625
            desc,rows,raw,excluded=mod.derive(data,rank,current,ib.latest(inputs/"bulk-scale-baseline"),assignment,tracked)
        assert len(excluded)==excluded_count and canonical(excluded)==report["structural_rejections"]
        models={m["va"]:m for m in report["models"]}
        assert len(models)==len(report["models"])==len(desc)==count and set(models)==set(desc)
        lines=["gt403-"+folder+"-v1"]
        for va,d in sorted(desc.items()):
            a=va+base
            assert va in symbols and va in current and current[va]["defined_symbol"]=="1"
            assert not current[va]["machine_lift"] and not current[va]["semantic_model"]
            assert a not in existing and a not in machine_rows and a not in out
            m=models[va]
            assert m["name"]==rows[va]["name"]==names[a]
            assert m["size"]==len(raw[va]) and m["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()
            assert m["words"]==[f"{v:08x}" for v, in struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==m["descriptor"] and m["native_cases"]==16 and len(m["case_evidence"])==16
            for seed in range(16):
                vals,e=mod.fixture(va,d,seed,raw)
                assert canonical(e)==m["case_evidence"][seed],(folder,hex(va),seed)
                lines.append(" ".join(f"{v:x}" for v in vals))
            if mod is cl:
                model="TreeClearBulkModel::Clear"
                objects=["initialized_finite_balanced_tree_header_and_nodes","original_recursive_erase_and_header_reset","no_actual_allocator_or_object_lifetime"]
                callbacks=[("synthetic_defined_deallocate:" if x["kind"] else "synthetic_defined_destructor:")+hex(x["rec"]["target_va"]) for x in d["boundaries"]]
            elif mod is de:
                model="TreeDirectEraseModel::Erase"
                objects=["initialized_finite_acyclic_tree","original_right_first_recursive_erasure","no_post_deallocation_node_access","no_actual_allocator_or_object_lifetime"]
                callbacks=["synthetic_import:free"]
            elif mod is ti:
                model="TreeInsertBulkModel::Insert"
                objects=["initialized_finite_valid_numeric_key_tree","original_comparator_and_FDE_rebalance_rotations","successful_allocation_only_no_unwind_or_lifetime"]
                callbacks=["synthetic_defined_allocate:"+hex(d["allocation"]["rec"]["target_va"])]
                if d["copy"]:
                    objects.append("synthetic_copy_snapshot_not_actual_nontrivial_construction")
                    callbacks.append("synthetic_defined_copy:"+hex(d["copy"]["rec"]["target_va"]))
                else:objects.append("original_trivial_copy")
            else:
                model="BoostTrackedSlotModel::Construct"
                objects=["exact_tagged_inline_function_assignment","null_or_initialized_trackable_pointer","empty_tracking_vector_only","positive_noncontended_weak_count","no_registration_invocation_ownership_unwind_or_lifetime"]
                callbacks=["synthetic_import:malloc"]
            assert m["model"]==model
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=True,conditional_global=mod is bs,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+folder.replace("-","_"):True})
        assert fixture_text=="\n".join(lines)+"\n",folder
    assert len(out)==159 and sum(r["native_cases"] for r in out.values())==2544
    return out
