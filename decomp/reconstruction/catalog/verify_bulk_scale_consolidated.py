"""Consolidate three bulk families with exact native replay and independent compiled fixtures."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import iterator_copy_bulk as ib
import boost_inline_assignment as bi
import numeric_tree_find as nt
import copy_loop_families as cp
import trivial_copy_forwarders as tc

BATCHES=(
    ("iterator-copy-bulk",ib,73,16,1,"49a552086246e51668a08c699bd7970c67ce32a14fce4798be813fdc725869a2","e19769a23d212fa0814eced7b64b0fde8ddf174297f791dca72447db8a8a4f10","625f4ef73d1afad5a4a19e799dbf451a35b1d76f40b3e93ac4e272fff785dd90"),
    ("boost-inline-assignment",bi,99,16,0,"5b69918b3d3afcc0613163f7c18183e17725823ca88436cb938e2f9b4915778e","06d5c9f5a8eec36ea18480a0df7015f2d6989d6562408512905f450c3a5c3be5","cd670aa2f7b9e722e5562366236a0664e809424bc5206c754e94fb19d3f4ca56"),
    ("numeric-tree-find",nt,33,32,19,"69755e5afea949f851d4bb5a7bd4810c94ae964d5514d91b6f02472d784abcfc","7a672efcc4632be140562bd38a3573d990594fdc5db8646fcca407b711ea7212","e252cedb8ab3113d1704cf0decc9a9f733a99b07039512bfe01fa47befbd0a31"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==ib.lift.SHA
    current=ib.latest(inputs/"bulk-scale-baseline")
    copy=json.loads(pinned(inputs/"copy-loop-families"/"copy-loop-families-evidence.json",ib.COPY_SHA))
    trivial=json.loads(pinned(inputs/"trivial-copy-forwarders"/"trivial-copy-forwarders-evidence.json",ib.TRIVIAL_SHA))
    out={}
    for folder,mod,count,cases,excluded_count,eh,fh,vh in BATCHES:
        path=inputs/folder
        report=json.loads(pinned(path/(folder+"-evidence.json"),eh))
        fixture_text=pinned(path/(folder+"-fixtures.txt"),fh).decode()
        assert pinned(path/"compiled-native-result.txt",vh).decode().strip()==f"models={count} comparisons={count*cases}"
        assert report["elf_sha256"]==ib.lift.SHA and report["source_catalog_artifact"]==ib.CATALOG
        assert report["inspection_artifact"]==tc.af.INSPECTION and report["coverage_credit"]==0
        assert report["native_cases"]==count*cases and not report["rejected"]
        if mod is ib:
            assert report["copy_artifact"]==16617007027 and report["trivial_artifact"]==16623298519
            desc,rows,raw,excluded=mod.derive(data,rank,current,copy,trivial,cp.load_catalog(inputs/"copy-destruction-baseline"),tc.current_catalog(inputs/"copy-construction-baseline"))
        elif mod is bi:
            desc,rows,raw,common,excluded=mod.derive(data,rank,current)
            assert canonical(common)==report["common"]
        else:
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
            if mod is ib:
                model="IteratorCopyBulkModel::Copy"
                objects=["initialized_bounded_iterator_ranges","original_iterator_and_copy_loop_closure"]
                if d["kind"]:
                    objects+=["trivial_copy_overlap_domain"]
                    callbacks=["synthetic_import:memmove"]
                else:
                    objects+=["disjoint_nontrivial_elements","synthetic_assignment_snapshot_not_real_assignment"]
                    callbacks=["synthetic_defined_assignment:"+hex(d["assignment"]["target_va"])]
            elif mod is bi:
                model="BoostInlineAssignmentModel::"+("Assign","Swap","Move")[d["kind"]]
                objects=["initialized_empty_or_tagged_inline_storage","no_manager_dispatch_or_callable_invocation","no_object_ownership_or_unwind"]
                global_binding=d["kind"]==0
                if global_binding:objects+=["exact_GLOB_DAT_stored_vtable_binding"]
            else:
                model="NumericTreeFindModel::Find"
                objects=["initialized_valid_finite_numeric_key_RB_tree","primitive_exact_comparator","no_allocation_mutation_or_unwind"]
            assert m["model"]==model
            out[a]=dict(model=model,native_cases=cases,game_state_local_closure=True,conditional_global=global_binding,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+folder.replace("-","_"):True})
        assert fixture_text=="\n".join(lines)+"\n",folder
    assert len(out)==205 and sum(r["native_cases"] for r in out.values())==3808
    return out
