"""Consolidated independently pinned reconstruction artifacts. Replay each
exact original root and closure against pinned fixtures and verdict. Reject
overlap with the baseline, existing semantic roots, machine roots or each
other. No coverage for dependencies already modeled or rejected roots."""
import collections,csv,hashlib,io,json
from verify_game_clock_state import pinned
import allocation_growth_families as ag
import allocation_extension_families as ae
import avatar_clothing_end_families as avatar
import vector_capacity_families as vc
af=ag.af
BATCHES=(
    ("allocation-growth-families",ag,122,73,"1eb9307d263bc385c05bb92766ea6049c5f07f1b85cf1ebe5a70a4c213604a69","6ac10a32027adbf339809ad5e892acef938ad79284c358a5802d570405a9d41a","2193984097542aeef6dde3903cd219c3fb082bcdd79b3e9e8aa7bb0366540fbb"),
    ("allocation-extension-families",ae,158,31,"e9727c0ee668c6de6457c905bd18b86eceb34244e0ca1dc6e3fe43eef2c6170a","6cf6c030093a35a0d4c6fdca7124f579666257e69db250f89c2f945bd914e7dd","b01c6b68e2690d64655013397d028582f8a47ad757733a0964cc1867d7ea073c"),
    ("avatar-clothing-end-families",avatar,76,0,"64ea43238ed0c489a1987610662f34f09863781a0ae90d1810af55943d54bd5b","c9379f76e12d1b3ab7e2712a1100cdcb6f48ceb4b44b6e6c25dee58940ab4cf7","bed574df6157ababbbdf5fcd1f43b97d8cbcd74f530aa2ddcacfadcd64b707fc"),
    ("vector-capacity-families",vc,107,0,"e9f69812275d34399c498ddfcd4af52154f261cbf08693864d6383da751f9730","c7c4053a99b719837487b0a2e0534a584f133df3b186dcc482fedcad34a375ff","a6f204211a2ff6d88d738d92dd3b493ea19525f133b98896c7eff8847c8a74a0"),
)
def canonical(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,inspection,closure,fde,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==ag.lift.SHA
    t,syms=ag.lift.read_elf(data);assert t==text and syms==symbols
    catalog=inputs/"allocator-growth-baseline"
    summary=json.loads(pinned(catalog/"catalog-summary.json",ag.SUMMARY_SHA))
    assert summary["elf_sha256"]==ag.lift.SHA and summary["unique_modeled_dynamic_starts"]==25463
    native={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(pinned(catalog/"native-functions.tsv",ag.INVENTORY_SHA).decode()),delimiter="\t")}
    rank=json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA))
    prior=json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA))
    extra=json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA))
    out={};all_events=collections.Counter()
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==ag.lift.SHA and report["source_catalog_artifact"]==ag.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        alloc=mod in (ag,ae)
        if alloc:
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=mod.derive(data,rank,prior,extra,native)
            assert proof==report["global_proof"]
        else:image,desc,rows,raw,excluded=mod.derive(data,rank,native)
        assert excluded==report["structural_rejections"] and len(excluded)==rejects
        evidence={r["va"]:r for r in report["models"]}
        assert len(evidence)==len(report["models"])==len(desc)==count and set(evidence)==set(desc)
        assert set(fixtures)=={(va,seed) for va in desc for seed in range(16)}
        per_batch=collections.Counter()
        for va,r in evidence.items():
            d=desc[va];a=va+base;n=native[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert names[a]==n["name"]==rows[va]["name"]==r["name"]
            assert r["native_cases"]==16 and r["size"]==len(raw[va]) and r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            assert canonical(d)==r["descriptor"] and len(r["case_evidence"])==16
            if alloc:
                model=("AllocationGrowthFamiliesModel::" if mod is ag else "AllocationExtensionFamiliesModel::")+("VectorAllocate" if d["vector"] else "ContainerAllocate")
                objects=["exact_affine_element_count","original_allocator_and_optional_vector_traits_closure","initialized_header_and_global_counters","singleton_existing_key_or_reentrant_accounting","bounded_synthetic_heap_and_lock_imports"]
                callbacks=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:malloc","synthetic_import:memset"]
            elif mod is avatar:
                model="AvatarClothingEndFamiliesModel::EndBeforeDispatch"
                objects=["initialized_concrete_primary_receiver","exact_vtable_relocation_and_zero_offset_RTTI_path","original_base_store_and_null_return_or_virtual_entry","target_body_not_executed"]
                callbacks=[]
            else:
                model="VectorCapacityFamiliesModel::CheckLenNonthrowing"
                objects=["nonthrowing_nonnegative_logical_pointer_interval","exact_size_max_size_allocator_traits_and_std_max_closure","receiver_independent_limit_constant","no_actual_array_allocation_or_exception_claim"]
                callbacks=[]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                vals,actual=mod.fixture(va,d,seed,raw,edges,slots,bindings) if alloc else mod.fixture(va,d,seed,raw)
                assert vals==fixtures[va,seed] and canonical(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
                if alloc:
                    mode=seed//2;ids=[ev[0] for ev in e["events"]]
                    assert ids==([] if mode<2 else [1,2,5] if mode==2 else [1,2,3,5])
                    assert not set(e["trace"])&af.FORBIDDEN
                    per_batch.update(ids)
                elif mod is avatar:
                    assert len(e["events"])==int(bool(seed//2%2))
                    per_batch["dispatch"]+=len(e["events"])
                    per_batch["null"]+=int(not e["events"])
                else:
                    assert va+76 not in e["trace"]
                    per_batch["saturated"]+=int(e["saturated"])
                    per_batch["cases"]+=1
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=alloc,
                conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
                callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if alloc:assert per_batch=={1:count*12,2:count*12,3:count*10,5:count*12}
        elif mod is avatar:assert per_batch=={"dispatch":608,"null":608}
        else:assert per_batch=={"saturated":0,"cases":1712}
    assert len(out)==463 and sum(r["native_cases"] for r in out.values())==7408
    return out
