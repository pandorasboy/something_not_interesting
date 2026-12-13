"""Exact conditional erasure, deletion and creation closures; no duplicate dependency credit."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import vector_range_erase as vr
import tree_erase_bulk as te
import deleting_wrapper_bulk as dw
import tree_create_bulk as cr
import trivial_copy_forwarders as tc

BATCHES=(
    ("vector-range-erase",vr,79,16,0,"8e43a73f4c035d1e20187d166e3628d7b74b17e75310f21060b164e732bd8a94","3ae4df58321cdd361b460ba39eb1232bcbae7363d001f5bc4fe2ae63467a3548","65788e1b48882976b3255fe3471624f5657eaf5f9f66cac6936aac85f7d847e0"),
    ("tree-erase-bulk",te,119,16,0,"b6d501855e6cf759aa0fb3f830259189c488f85623511f03ea3635285082cbe4","24a82455e95e3f0a4ecf338342d87f8a8f7b40d91a0ad711a55ddb3dbb0cf24c","8590bdde70164ba1b8a49f56ee78767192fe0458ab8100db920180f47946ad14"),
    ("deleting-wrapper-bulk",dw,130,16,7,"f19fd2f079b6020e4ad00d01c8a8855c5c50e23883055d2d02a6f2459a8b9bdb","a6d2c40df5eb5465c7f652e2b009b0caec8d14090ae860e4c02cafe21297b893","70f896a666be08983dae30ce220fe01507d37ec7c508805cbb41b2feadec596e"),
    ("tree-create-bulk",cr,105,16,0,"a6b6ec5a7e9327e9ac1f7d9c569cb1f28e0e05743e1d684bd290ae488dd7113c","f207c1774d52a89c31a48f09dd9b1484dc15b251b5f3cc226d4c24344c7467dd","5f33ff335481892047685422065c6881e5581d88859e20d7821ee08ac03192c5"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==vr.lift.SHA
    current=vr.latest(inputs/"post-bulk-scale-baseline")
    out={}
    for folder,mod,count,cases,excluded_count,eh,fh,vh in BATCHES:
        path=inputs/folder
        report=json.loads(pinned(path/(folder+"-evidence.json"),eh))
        fixture_text=pinned(path/(folder+"-fixtures.txt"),fh).decode()
        assert pinned(path/"compiled-native-result.txt",vh).decode().strip()==f"models={count} comparisons={count*cases}"
        assert report["elf_sha256"]==vr.lift.SHA and report["source_catalog_artifact"]==vr.CATALOG
        assert report["inspection_artifact"]==tc.af.INSPECTION and report["coverage_credit"]==0
        assert report["native_cases"]==count*cases and not report["rejected"]
        desc,rows,raw,excluded=mod.derive(data,rank,current)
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
            assert canonical(d)==m["descriptor"] and m["native_cases"]==cases and len(m["case_evidence"])==cases
            for seed in range(cases):
                vals,e=mod.fixture(va,d,seed,raw)
                assert canonical(e)==m["case_evidence"][seed],(folder,hex(va),seed)
                lines.append(" ".join(f"{v:x}" for v in vals))
            global_binding=False
            callbacks=[]
            if mod is vr:
                model="VectorRangeEraseModel::"+("EraseAtEnd" if d["kind"] else "DestroyIterators")
                objects=["initialized_bounded_vector_or_iterator_range","original_iterator_and_range_control","synthetic_nonmutating_element_destroy_not_actual_lifetime"]
                callbacks=["synthetic_defined_destroy:"+hex(d["trait"]["target_va"])]
            elif mod is te:
                model="TreeEraseBulkModel::"+("EraseSubtree" if d["kind"] else "DestroyNode")
                objects=["initialized_finite_acyclic_tree","original_right_first_recursive_erasure","no_post_deallocation_node_access","no_actual_allocator_or_object_lifetime"]
                callbacks=[("synthetic_defined_deallocate:" if x["kind"] else "synthetic_defined_destructor:")+hex(x["rec"]["target_va"]) for x in d["boundaries"]]
            elif mod is dw:
                model="DeletingWrapperBulkModel::DestroyThenDelete"
                objects=["same_owner_alias_or_unique_zero_offset_RTTI_path","original_D0_and_operator_delete_linkage","normal_return_nonmutating_destructor_boundary","no_actual_destructor_or_heap_lifetime"]
                callbacks=["synthetic_defined_destructor:"+hex(d["destructor"]["target_va"]),"synthetic_import:free"]
            else:
                model="TreeCreateBulkModel::"+("ConstructAdapter" if d["kind"] else "CreateNode")
                objects=["initialized_disjoint_source_and_destination","original_allocator_reference_value_pointer_and_placement_new","successful_allocation_only_no_unwind_or_lifetime"]
                if d["allocation"]:callbacks.append("synthetic_defined_allocate:"+hex(d["allocation"]["rec"]["target_va"]))
                if d["copy"]:
                    objects.append("synthetic_copy_snapshot_not_actual_nontrivial_construction")
                    callbacks.append("synthetic_defined_copy:"+hex(d["copy"]["rec"]["target_va"]))
                else:objects.append("original_trivial_copy")
            assert m["model"]==model
            out[a]=dict(model=model,native_cases=cases,game_state_local_closure=True,conditional_global=global_binding,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+folder.replace("-","_"):True})
        assert fixture_text=="\n".join(lines)+"\n",folder
    assert len(out)==433 and sum(r["native_cases"] for r in out.values())==6928
    return out
