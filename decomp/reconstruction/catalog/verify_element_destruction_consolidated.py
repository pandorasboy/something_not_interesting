"""Consolidated vector iteration and concrete background destructor replay
against pinned catalog 163. Exact ELF and fixture evidence; no double credit."""
import collections,hashlib,json,struct
from verify_game_clock_state import pinned
import vector_element_destruction_families as ve
import background_vector_delete_families as bg
af=ve.af
BATCHES=(
    ("vector-element-destruction-families",ve,211,16,"255fd8f7fa0a00c7e5ab6db55f9643d52ba6f896dd3c4edbdb5ef9728141f12f","df4be95c6fe6f282a21dcb001e65d4d5caad3b6e53594c1b7d8ad13d9683775c","8ef21e4aa9791bc27331c14cc1ef9df19efe82fc9397ef1ad24291e6c7e29fbf"),
    ("background-vector-delete-families",bg,52,0,"f5983bbbdbd6727f1ba75ecf1a951105f793dbcd1bacbeef6cb6e0202874f8ef","7e5a83b907d11aec5c0607aa4114ced49d159eba0435beffe2b362bf1374cee2","7aa278e06b886a1cea34c5994bc0bff399dd17eef635cfc8846341a79e153104"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,inspection,closure,fde,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==ve.lift.SHA
    t,syms=ve.lift.read_elf(data);assert t==text and syms==symbols
    native=ve.current_catalog(inputs/"element-destruction-baseline")
    old=ve.vb.load_catalog(inputs/"copy-destruction-baseline")
    rank=json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA))
    prior=json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA))
    extra=json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA))
    out={}
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==ve.lift.SHA and report["source_catalog_artifact"]==ve.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is ve:
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=ve.derive(data,rank,prior,extra,old,native)
            assert canonical(proof)==report["global_proof"]
            assert collections.Counter(r["reason"] for r in excluded)=={"already_machine_modeled_dependency":13,"std_allocator_base_not_in_custom_closure":3}
            assert all(native[r["va"]]["machine_lift"] and r["va"]+base in machine_rows for r in excluded if r["reason"]=="already_machine_modeled_dependency")
        else:
            image,t,syms=bg.sd.setup(data);assert t==text and syms==symbols
            desc,raw,rows,common,sentinel,excluded=bg.derive(image,t,syms,rank,native)
            assert canonical(common)==report["common"] and canonical(sentinel)==report["sentinel"]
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
            assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])]
            assert canonical(d)==r["descriptor"] and len(r["case_evidence"])==16
            if mod is ve:
                model="VectorElementDestructionFamiliesModel::"+("DestroyVector" if d["full"] else "DestroyRange")
                objects=["initialized_nonnegative_logical_vector_interval","exact_original_ordered_element_iteration","explicit_normally_returning_nonmutating_trait_destroy_boundary_not_element_lifetime"]
                callbacks=["synthetic_defined_element_destroy:"+d["trait_boundary"]["symbol"]]
                if d["full"]:
                    objects+=["original_allocator_reference_base_and_deallocation_closure","null_or_live_header","singleton_existing_key_or_reentrant_accounting"]
                    callbacks+=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:free"]
                stats["full" if d["full"] else "range"]+=1
            else:
                model="BackgroundVectorDeleteFamiliesModel::"+("ReleaseOwnedBuffer" if d["kind"]==0 else "DestroyBackground")
                objects=["initialized_null_or_disjoint_owned_buffer"] if not d["kind"] else ["concrete_primary_receiver","exact_empty_COW_sentinel_identity","null_audio_channels","original_vptr_and_base_cleanup"]
                if d["kind"]>=2:objects+=["null_or_nonterminal_shared_control_block"]
                if d["kind"]>=3:objects+=["null_texture_slots","empty_logical_vector_ranges_with_optional_disjoint_backing"]
                if d["kind"]==4:objects+=["zero_offset_primary_RTTI_D0"]
                callbacks=["synthetic_import:free"] if d["kind"] in (0,3,4) else []
                stats["kind"+str(d["kind"])]+=1
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is ve:vals,actual=ve.fixture(va,d,seed,raw,edges,slots,bindings)
                else:vals,actual=bg.fixture(image,va,raw[va],d,seed,raw,common)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                mode=seed//2
                if mod is ve:
                    capacity=(0,0,1,2,3,1,2,4)[mode];used=capacity if mode%2 else capacity//2
                    ids=[ev[0] for ev in e["events"]]
                    assert ids==[6]*used+([1,4,5] if d["full"] and capacity else [])
                    assert len(e["boundary_hits"])==used and not set(e["trace"])&af.FORBIDDEN
                    stats.update(ids)
                else:stats["free"]+=len(e["heap_import_events"])
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=(mod is ve and d["full"]),conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is ve:assert stats=={"full":112,"range":99,6:3798,1:1344,4:1344,5:1344}
        else:assert stats=={"kind0":34,"kind1":1,"kind2":1,"kind3":1,"kind4":15,"free":896}
    assert len(out)==263 and sum(r["native_cases"] for r in out.values())==4208
    return out
