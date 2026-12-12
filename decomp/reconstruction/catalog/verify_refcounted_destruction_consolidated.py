"""Consolidated concrete reference-counted destructor chain replay against
catalog 164. Exact original ELF and pinned fixtures/compiled verdicts;
reused helper and allocator roots receive no new credit."""
import collections,hashlib,json,struct
from verify_game_clock_state import pinned
import refcounted_base_destructors as rb
import refcounted_vector_destructors as rv
import refcounted_smartptr_destructors as rs
import async_result_destructors as ar
af=rb.af
BATCHES=(
    ("refcounted-base-destructors",rb,16,27,"facf67650feb4e86b4c90a763c69c5ed7f589f1000a05aecd6efe77000dc0ebf","bce1a4e8991c5f9aed246b705aa0a0c7f4433af3a63d025401e0ff7ab944e888","244350282ffa7e410e7336425f1c43226f506cd317ea0aeefc4584b1072bba16"),
    ("refcounted-vector-destructors",rv,31,44,"1f87e9545d3d2bd65ac5ef01cd789da640b3f455da0be3ea16c077f3ab855077","e70e5e1e35d7e040eb07bafc2520dde056e0ba333eaedeb2afd3999a9b810a74","0a9acac9254d0c352f1c0bda3a4649f34fe19cafa09905b170b1584aeeb1ebb3"),
    ("refcounted-smartptr-destructors",rs,7,2,"bfd79f2df0567477404111dc7011726c46cb465aec5641a04730deba993ec395","4df4dedf9013c1254b43413b115cf71c99fecdf796dfe2045184e156b6af6724","16fbf83fa2da54bcca300c40e58c7f44064111868f60883343d950f544fdcb26"),
    ("async-result-destructors",ar,71,2,"cd2845e0611ced327c7c85e158eeac3f478f869bf054b5a7a87790813bc491fc","8dcbff437e62de216294eb15b7093e28f02d300e25d3cfdf3503512521c735dd","de675910aac1c3b90cfe85ab2e4d4f540a400e7a97c2916f12cededf66ecdaf8"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,inspection,closure,fde,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==rb.mc.lift.SHA
    image,t,syms=rb.sd.setup(data);assert t==text and syms==symbols
    native=rb.current_catalog(inputs/"refcounted-destruction-baseline")
    old=rv.ve.vb.load_catalog(inputs/"copy-destruction-baseline")
    previous=rv.ve.current_catalog(inputs/"element-destruction-baseline")
    rank=json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA))
    prior=json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA))
    extra=json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA))
    helpers=json.loads(pinned(inputs/"refcounted-smartptr-destructors"/"async-base-helper-inspection.json",ar.HELPER_SHA))
    assert canonical(rs.inspect_async(image,text,symbols))==helpers
    out={}
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==rb.mc.lift.SHA and report["source_catalog_artifact"]==rb.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is rv:
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=rv.derive(data,rank,prior,extra,old,previous,native)
            assert canonical(proof)==report["global_proof"]
        else:
            image,t,syms=rb.sd.setup(data);assert t==text and syms==symbols
            if mod is ar:
                desc,raw,rows,common,excluded=ar.derive(image,t,syms,rank,native,helpers)
                assert canonical(common)==report["common"] and report["helper_artifact"]==16622010940
            else:desc,raw,rows,excluded=mod.derive(image,t,syms,rank,native)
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
            if mod is rb:
                model="RefcountedBaseDestructorsModel::Destroy"
                objects=["concrete_primary_receiver_and_exact_zero_offset_RTTI_path","original_ordered_vptr_store_chain","constant_nondeleting_path"]
                stats["chain"+str(len(d["chain"]))]+=1
            elif mod is rv:
                model="RefcountedVectorDestructorsModel::Destroy"
                objects=["concrete_primary_receiver_and_exact_zero_offset_RTTI_path","original_member_forwarding_and_vptr_stores","original_vector_iteration_base_deallocation_and_accounting_closure","bounded_initialized_null_or_live_header","explicit_nonmutating_normal_return_element_destroy_boundary"]
                callbacks=["synthetic_defined_element_destroy:"+d["trait_boundary"]["symbol"],"synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:free"]
            elif mod is rs:
                model="RefcountedSmartptrDestructorsModel::"+("Destroy" if d["kind"] else "DecRef")
                objects=["initialized_positive_nonterminal_count","original_atomic_decrement","no_terminal_dispatch_or_concurrency"]
                if d["kind"]:objects+=["concrete_primary_receiver_and_exact_zero_offset_RTTI_path","original_smartptr_exchange_and_member_forwarding"]
                stats["kind"+str(d["kind"])]+=1
            else:
                model="AsyncResultDestructorsModel::"+("DestroyResult" if d["kind"] else "DestroyBase")
                objects=["concrete_primary_receiver","initialized_nonnull_Internal_with_exact_null_parent","original_getImpl_and_pointer_inequality","original_atomic_exchange_and_nonterminal_release","no_parent_detach_or_terminal_dispatch"]
                if d["kind"]:objects+=["exact_zero_offset_RTTI_path","optional_distinct_member_control"]
                stats["kind"+str(d["kind"])]+=1
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is rv:vals,actual=rv.fixture(va,d,seed,raw,edges,slots,bindings)
                elif mod is ar:vals,actual=ar.fixture(va,d,seed,raw,common)
                else:vals,actual=mod.fixture(va,d,seed,raw)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                mode=seed//2
                if mod is rv:
                    capacity=(0,0,1,2,3,1,2,4)[mode];used=capacity if mode%2 else capacity//2
                    ids=[ev[0] for ev in e["events"]];assert ids==[6]*used+([1,4,5] if capacity else [])
                    assert len(e["boundary_hits"])==used and not set(e["trace"])&af.FORBIDDEN
                    stats.update(ids)
                elif mod is rb:stats["stores"]+=len(e["stores"])
                else:stats["releases"]+=e["trace"].count(rs.bs.DECREF)
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod is rv,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is rb:assert stats=={"chain1":2,"chain2":14,"stores":480}
        elif mod is rv:assert stats=={6:558,1:372,4:372,5:372}
        elif mod is rs:assert stats=={"kind0":1,"kind1":6,"releases":88}
        else:assert stats=={"kind0":1,"kind1":70,"releases":1976}
    assert len(out)==125 and sum(r["native_cases"] for r in out.values())==2000
    return out
