"""Consolidated copy/constructor families against exact catalog 165.
Pinned artifacts, independent original replay and compiled verdicts.
Reused closure roots and inspection-only helpers receive no new credit."""
import collections,hashlib,json,struct
from verify_game_clock_state import pinned
import trivial_copy_forwarders as tc
import allocate_copy_pointer_families as ap
import async_result_copy_families as ar
import allocate_copy_iterator_families as ai
af=tc.af
BATCHES=(
    ("trivial-copy-forwarders",tc,53,4,"e6303153b51e24105438dce3c673dfbde96fdbf7b6f14bb4afa1f312835239d7","88f5e66502401b193e06f6cb2a3da0c11272bc43318a103a1a0f61d036d68b17","d059d99db69bf010636922fcd48535966f179cf92f51558bfca4665dbc791c6a"),
    ("allocate-copy-pointer-families",ap,96,49,"ba5d992de4a387e95a08839691ec8526a802145a95c908d2a278073d5781a145","f1f60e29502e1843a4b834f69b870cda8a34b7070d1c92c67ab33f96c828c9ab","e50116197f8f283124b959ebf4659b4524d59329203db976530ea9c0569f43ed"),
    ("async-result-copy-families",ar,139,76,"cb87a3d56252b3aeedb99f3438d05bf58d79755d5103e50b417d0e78f48ae0f6","16b073f24666dc9282752bf18e3d0172dc271390cae1d7c281ca62243c9c22f2","7d81b8d0ca81bfee812f5c065e29ed6ddb6757a765b661d89009dabda8456cf0"),
    ("allocate-copy-iterator-families",ai,96,49,"e7b493ccb7ee8f0f9329c868f0daa6cf92a54683906a486e41a18924180e8fa9","695617712f395cc1e3e44360761538df2a750554a9c69245676838a657b3bda4","85676170ba6366417c79316e814e32d2ea35625ac5ecfd66938516927815260f"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,inspection,closure,fde,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    native=tc.current_catalog(inputs/"copy-construction-baseline")
    old=ap.load160(inputs/"allocator-growth-baseline")
    previous=tc.cp.load_catalog(inputs/"copy-destruction-baseline")
    rank=json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA))
    prior=json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA))
    extra=json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA))
    rejected=json.loads(pinned(inputs/"allocation-extension-families"/"allocation-extension-families-evidence.json",ap.afn.REJECT_SHA))
    helpers=json.loads(pinned(inputs/"trivial-copy-forwarders"/"copy-constructor-dependency-inspection.json",ar.INSPECT_SHA))
    assert canonical(tc.inspect_copy_dependencies(data,rank))==helpers and helpers["coverage_credit"]==0 and len(helpers["helpers"])==1362 and len(helpers["rejected"])==1
    out={}
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==tc.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is tc:
            desc,rows,raw,excluded=tc.derive(data,rank,native)
        elif mod is ar:
            image,t,syms=ar.sd.setup(data);assert t==text and syms==symbols
            desc,raw,rows,common,excluded=ar.derive(data,image,t,syms,rank,native,helpers)
            assert canonical(common)==report["common"] and report["dependency_artifact"]==16623298519
        else:
            args=(data,rank,prior,extra,rejected,old,previous,native)
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=mod.derive(*args,helpers) if mod is ai else mod.derive(*args)
            assert canonical(proof)==report["global_proof"]
            if mod is ai:assert report["dependency_artifact"]==16623298519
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
            callbacks=[]
            if mod is tc:
                model="TrivialCopyForwardersModel::Copy"
                objects=["initialized_bounded_trivial_byte_intervals","exact_original_pointer_arithmetic_and_forwarding","overlap_safe_snapshot_memmove"]
                callbacks=["synthetic_import:memmove"]
                stats["wrapper" if d["wrapper"] else "loop"]+=1
                if d["wrapper"] and native[d["loop"]]["semantic_model"]=="CopyLoopFamiliesModel::PointerMemmove":
                    assert d["loop"]+base in existing
                    stats["reused_wrappers"]+=1
            elif mod is ar:
                model="AsyncResultCopyFamiliesModel::"+("CopyDerived" if d["kind"] else "CopyResult")
                objects=["concrete_primary_receiver_and_exact_zero_offset_RTTI_path","distinct_initialized_source_and_destination","null_or_distinct_positive_nonoverflowing_refcounts","original_atomic_copy_increment_and_exchange","original_ordered_vptr_store_chain","no_contention_or_unwind"]
                stats["kind"+str(d["kind"])]+=1
            else:
                model=("AllocateCopyIteratorFamiliesModel::" if mod is ai else "AllocateCopyPointerFamiliesModel::")+("AllocateAndCopy" if d["full"] else "CopyRange")
                objects=["bounded_initialized_disjoint_source_and_destination","original_ordered_copy_iteration_and_address_of","synthetic_normal_return_snapshot_at_exact_trait_construct_target_not_actual_element_construction"]
                if mod is ai:objects+=["original_iterator_dereference_increment_base_and_inequality"]
                callbacks=["synthetic_defined_construct:"+d["construct"]["symbol"]]
                if d["full"]:
                    assert d["allocation"]+base in existing
                    objects+=["original_allocator_reference_and_allocation_accounting_closure","failed_allocation_only_empty_range"]
                    callbacks+=["synthetic_import:pthread_mutex_lock","synthetic_import:malloc","synthetic_import:memset","synthetic_import:pthread_mutex_unlock"]
                stats["full" if d["full"] else "range"]+=1
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is tc:vals,actual=tc.fixture(va,d,seed,raw)
                elif mod is ar:vals,actual=ar.fixture(va,d,seed,raw,common)
                else:vals,actual=mod.fixture(va,d,seed,raw,edges,slots,bindings)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                mode=seed//2
                if mod is tc:stats["memmove"]+=len(e["events"])
                elif mod is ar:
                    stats["cas"]+=e["trace"].count(ar.CAS);stats["stores"]+=len(e["stores"])
                else:
                    used=(0,0,1,0,2,4,1,3)[mode]
                    ids=[ev[0] for ev in e["events"]]
                    assert ids==(([1,2,5] if mode==1 else [1,2,3,5]) if d["full"] and mode else [])+[6]*used
                    assert len(e["boundary_hits"])==used and not set(e["trace"])&af.FORBIDDEN
                    assert len(e["copy_reads"])==len(e["copy_writes"])==used*d["stride"]
                    stats.update(ids)
                    if mod is ai:
                        stats["inequality"]+=e["trace"].count(d["inequality"])
                        stats["iterator_base"]+=e["trace"].count(d["iterator_base"])
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod in (ap,ai) and d["full"],conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is tc:assert stats=={"wrapper":45,"loop":8,"reused_wrappers":35,"memmove":636}
        elif mod is ar:assert stats=={"kind0":69,"kind1":70,"cas":2224,"stores":5568}
        else:
            expected={"full":48,"range":48,1:672,2:672,3:576,5:672,6:2112}
            if mod is ai:expected.update(inequality=3648,iterator_base=7296)
            assert stats==expected
    assert len(out)==384 and sum(r["native_cases"] for r in out.values())==6144
    from verify_job_async_consolidated import verify as verify_jobs
    jobs=verify_jobs(data,text,symbols,inputs,rank,native,helpers,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(jobs)
    out.update(jobs)
    assert len(out)==653 and sum(r["native_cases"] for r in out.values())==10448
    from verify_post_job_consolidated import verify as verify_post_job
    more=verify_post_job(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==725 and sum(r["native_cases"] for r in out.values())==11600
    from verify_post_string_consolidated import verify as verify_post_string
    more=verify_post_string(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==814 and sum(r["native_cases"] for r in out.values())==13024
    from verify_typed_async_consolidated import verify as verify_typed
    more=verify_typed(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==951 and sum(r["native_cases"] for r in out.values())==15216
    from verify_http_job_consolidated import verify as verify_http_job
    more=verify_http_job(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==1031 and sum(r["native_cases"] for r in out.values())==16496
    from verify_avatar_game_consolidated import verify as verify_avatar_game
    more=verify_avatar_game(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==1040 and sum(r["native_cases"] for r in out.values())==16720
    from verify_bulk_scale_consolidated import verify as verify_bulk_scale
    more=verify_bulk_scale(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==1245 and sum(r["native_cases"] for r in out.values())==20528
    from verify_erase_create_consolidated import verify as verify_erase_create
    more=verify_erase_create(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==1678 and sum(r["native_cases"] for r in out.values())==27456
    from verify_tree_tracked_consolidated import verify as verify_tree_tracked
    more=verify_tree_tracked(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==1837 and sum(r["native_cases"] for r in out.values())==30000
    from verify_post_tracked_consolidated import verify as verify_post_tracked
    more=verify_post_tracked(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2057 and sum(r["native_cases"] for r in out.values())==33552
    from verify_tree_copy_hand_consolidated import verify as verify_tree_copy_hand
    more=verify_tree_copy_hand(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2084 and sum(r["native_cases"] for r in out.values())==34016
    from verify_post177_consolidated import verify as verify_post177
    more=verify_post177(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2121 and sum(r["native_cases"] for r in out.values())==34624
    from verify_post178_consolidated import verify as verify_post178
    more=verify_post178(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2173 and sum(r["native_cases"] for r in out.values())==36288
    from verify_post179_consolidated import verify as verify_post179
    more=verify_post179(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2282 and sum(r["native_cases"] for r in out.values())==39840
    from verify_post180_consolidated import verify as verify_post180
    more=verify_post180(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2420 and sum(r["native_cases"] for r in out.values())==44256
    from verify_post181_consolidated import verify as verify_post181
    more=verify_post181(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2508 and sum(r["native_cases"] for r in out.values())==47072
    from verify_post182_consolidated import verify as verify_post182
    more=verify_post182(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2613 and sum(r["native_cases"] for r in out.values())==50432
    from verify_post183_consolidated import verify as verify_post183
    more=verify_post183(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2691 and sum(r["native_cases"] for r in out.values())==53024
    from verify_post184_consolidated import verify as verify_post184
    more=verify_post184(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==2994 and sum(r["native_cases"] for r in out.values())==60976
    from verify_post185_consolidated import verify as verify_post185
    more=verify_post185(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert len(more)==300 and sum(r["native_cases"] for r in more.values())==9696
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==3294 and sum(r["native_cases"] for r in out.values())==70672
    from verify_post186_consolidated import verify as verify_post186
    more=verify_post186(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert len(more)==301 and sum(r["native_cases"] for r in more.values())==9632
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==3595 and sum(r["native_cases"] for r in out.values())==80304
    from verify_post187_consolidated import verify as verify_post187
    more=verify_post187(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert len(more)==307 and sum(r["native_cases"] for r in more.values())==9824
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==3902 and sum(r["native_cases"] for r in out.values())==90128
    from verify_post188_consolidated import verify as verify_post188
    more=verify_post188(data,text,symbols,inputs,rank,names,base,machine_rows,{**existing,**out})
    assert len(more)==301 and sum(r["native_cases"] for r in more.values())==9632
    assert not set(out)&set(more)
    out.update(more)
    assert len(out)==4203 and sum(r["native_cases"] for r in out.values())==99760
    return out
