"""Consolidated copy/allocator/destructor replay against pinned catalog 162.
Exact original ELF, per-root provenance, full fixtures and compiled verdict;
no duplicated roots or credited closure-only dependencies."""
import collections,hashlib,json
from verify_game_clock_state import pinned
import copy_loop_families as cp
import avatar_extra_deleting_families as av
import allocation_final_families as afn
import vector_base_destruction_families as vb
af=cp.af
BATCHES=(
    ("copy-loop-families",cp,475,3,"12f33b2f1566e6fb9f7f1b8edf71b4702e07f961da9a089b57557c1d9cdc248b","1a1236b012ae0265c500a42af8df2f1edc8b828a4b20952ebca598c7bd3f0d39","f6b5c5aec554b44a2ad2e779072750be3718029306bac0d8542a90c91f19bbd6"),
    ("avatar-extra-deleting-families",av,24,0,"8d7c25cad42e65fd16efcd3383bd509739e5aeed0af1c924a7543284a6755f33","2956688585dabe9f06240edb5b8bd254d32a957511932b860aa9b3beb8264142","bede28d04506a341140123d63730295a99eceb3fa825ef41c0e6beb19bd13a53"),
    ("allocation-final-families",afn,28,3,"ab14bc1dd146e7796deca7a784869185488bf3448214ed4782eb8818b7b030b5","2e9b60d65679cb825c9d1a8072f3d809527f70df6b8bdd696019de7af86f0d29","eef3b52aed2e9b52ac50b3b66e1e08963a405643db157b380e4fd53d3c681d98"),
    ("vector-base-destruction-families",vb,112,3,"ce6057b9b2aee4c19faa0117fb27d3e763cd6eb23dec899af65b3b1ed0179d8a","0068ef84f0779a9ce87fdb2def1c64eac9a02f3d026b94309082249e97403277","bb48419a535b17de2e8e5a7d00878ce3291e798ed955f21573e264b4e2832257"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,inspection,closure,fde,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==cp.lift.SHA
    t,syms=cp.lift.read_elf(data);assert t==text and syms==symbols
    native=cp.load_catalog(inputs/"copy-destruction-baseline")
    rank=json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA))
    prior=json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA))
    extra=json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA))
    rejected=json.loads(pinned(inputs/"allocation-extension-families"/"allocation-extension-families-evidence.json",afn.REJECT_SHA))
    out={}
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==cp.lift.SHA and report["source_catalog_artifact"]==cp.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is cp:
            desc,rows,raw,excluded=cp.derive(data,rank,native)
        elif mod is av:
            image,t,syms=av.sd.setup(data);assert t==text and syms==symbols
            desc,raw,rows,common,avatar_extra,excluded=av.derive(image,t,syms,rank,native)
            assert canonical(common)==report["common"] and canonical(avatar_extra)==report["extra"]
        else:
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=(afn.derive(data,rank,prior,extra,rejected,native) if mod is afn else vb.derive(data,rank,prior,extra,native))
            assert canonical(proof)==report["global_proof"]
        assert canonical(excluded)==report["structural_rejections"] and len(excluded)==rejects
        evidence={r["va"]:r for r in report["models"]}
        assert len(evidence)==len(report["models"])==len(desc)==count and set(evidence)==set(desc)
        assert set(fixtures)=={(va,seed) for va in desc for seed in range(16)}
        stats=collections.Counter()
        for va,r in evidence.items():
            d=desc[va];a=va+base;n=native[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert names[a]==n["name"]==rows[va]["name"]==r["name"]
            assert r["native_cases"]==16 and r["size"]==len(raw[va]) and r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            if "words" in r:assert r["words"]==[f"{w:08x}" for w, in cp.struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==r["descriptor"] and len(r["case_evidence"])==16
            if mod is cp:
                model="CopyLoopFamiliesModel::"+("PointerMemmove" if d["kind"] else "AssignmentLoopBoundary")
                objects=["exact_original_loop_and_pointer_arithmetic","initialized_bounded_pointer_intervals", "overlap_safe_pointer_snapshot_memmove" if d["kind"] else "disjoint_synthetic_normal_return_assignment_not_native_assignment_body"]
                callbacks=["synthetic_import:memmove"] if d["kind"] else ["synthetic_defined_assignment:"+d["assignment"]["symbol"]]
                stats["memmove_roots" if d["kind"] else "assignment_roots"]+=1
                if d.get("wrapper"):stats["wrappers"]+=1
            elif mod is av:
                model="AvatarExtraDeletingFamiliesModel::Destroy"
                objects=["concrete_primary_receiver_and_zero_offset_RTTI","original_base_vptr_and_tree_cleanup","initialized_disjoint_owned_storage","ordered_synthetic_free"]
                callbacks=["synthetic_import:free"]
            elif mod is afn:
                model="AllocationFinalFamiliesModel::"+("VectorAllocate" if d["vector"] else "ContainerAllocate")
                objects=["exact_affine_element_count_and_source_address_dataflow","original_allocator_and_optional_vector_traits_closure","initialized_header_and_global_counters","singleton_existing_key_or_reentrant_accounting"]
                callbacks=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:malloc","synthetic_import:memset"]
                stats["vector" if d["vector"] else "container"]+=1
            else:
                model="VectorBaseDestructionFamiliesModel::Destroy"
                objects=["initialized_nonnegative_logical_vector_capacity_interval","exact_capacity_count_and_original_deallocation_closure","null_or_live_header","singleton_existing_key_or_reentrant_accounting","no_element_destruction_or_unwind"]
                callbacks=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:free"]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is cp:vals,actual=cp.fixture(va,d,seed,raw)
                elif mod is av:vals,actual=av.fixture(image,va,raw[va],d,seed,raw,common,avatar_extra)
                else:vals,actual=mod.fixture(va,d,seed,raw,edges,slots,bindings)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                mode=seed//2
                if mod is cp:stats["memmove" if d["kind"] else "assignment"]+=len(e["events"])
                elif mod is av:stats["free"]+=len(e["heap_import_events"])
                else:
                    ids=[ev[0] for ev in e["events"]]
                    if mod is afn:assert ids==([] if mode<2 else [1,2,5] if mode==2 else [1,2,3,5])
                    else:assert ids==([] if mode<2 else [1,4,5])
                    assert not set(e["trace"])&af.FORBIDDEN
                    stats.update(ids)
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod in (afn,vb),
                conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
                callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is cp:assert stats=={"assignment_roots":440,"memmove_roots":35,"wrappers":220,"assignment":14080,"memmove":420}
        elif mod is av:assert stats=={"free":1452}
        elif mod is afn:assert stats=={"container":16,"vector":12,1:336,2:336,3:280,5:336}
        else:assert stats=={1:1344,4:1344,5:1344}
    assert len(out)==639 and sum(r["native_cases"] for r in out.values())==10224
    return out
