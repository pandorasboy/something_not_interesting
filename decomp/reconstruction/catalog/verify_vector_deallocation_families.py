"""Re-derive 113 exact vector deallocation roots and original allocator
traits/ContainerAllocator closure. Replay every pinned active and null case."""
import collections,hashlib,json
import vector_deallocation_families as vf
from verify_game_clock_state import pinned
af=vf.af

def verify(data,text,symbols,batch,inspection,closure,fde,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"vector-deallocation-families-evidence.json","65ffdced214cd36c21a89c7fb6ba4577e12f668fba30464de5d89ccc3593639f"))
    assert report["elf_sha256"]==af.lift.SHA and report["source_catalog_artifact"]==af.CATALOG and report["inspection_artifact"]==af.INSPECTION
    assert not report["rejected"] and report["native_cases"]==1808
    assert pinned(batch/"compiled-native-result.txt","464a26272483ca7e57902fb3da028c29f75b8d9383f4de7eeaa20bd85efce5a3").decode().strip()=="113 independent vector-deallocation-families models, 1808 conditional native/compiled comparisons"
    lines=pinned(batch/"vector-deallocation-families-fixtures.txt","bed8805c4498b22bf17c180fe5b4961c4f3f82ddfec44e7e110306c52e9e4803").decode().splitlines()
    assert lines[0]=="gt403-vector-deallocation-families-v1" and len(lines)==1809
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<16 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    t,syms=af.lift.read_elf(data);assert t==text and syms==symbols
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=vf.derive(data,json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA)),
        json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)),json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA)))
    assert proof==report["global_proof"] and excluded==report["structural_rejections"] and len(excluded)==3
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(desc)==113 and set(evidence)==set(desc)
    assert set(fixtures)=={(va,seed) for va in desc for seed in range(16)}
    out={};event_counts=collections.Counter();paths=collections.Counter()
    for va,r in evidence.items():
        d=desc[va];a=va+base
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==16 and r["size"]==len(raw[va])==56 and r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"] and d["trait_skeleton"]=="8898d14ae137a2cc6390d775bc8a65d01630284c43bca1f4099a7587203f1a3e"
        assert r["model"]=="VectorDeallocationFamiliesModel::Deallocate" and len(r["case_evidence"])==16
        observed=set()
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=af.fixture(va,d,seed,raw,edges,slots,bindings)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            mode=seed//2;assert e["seed"]==seed and e["kind"]==1 and e["mode"]==mode and not set(e["trace"])&af.FORBIDDEN
            observed.add((e["bias"],mode));events=e["events"];ids=[ev[0] for ev in events]
            assert ids==([] if mode<2 else [1,4,5])
            assert all(e["trace"].count(p)==int(mode>=2) for p in [*d["additional_bodies"],af.REF,af.F])
            if events:
                assert events==[[1,e["bias"]+af.MUTEX,0,0,0],[4,vals[9],0,0,0],[5,e["bias"]+af.MUTEX,0,0,0]]
            event_counts.update(ids);paths[mode]+=1
        assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
        out[a]=dict(model=r["model"],native_cases=16,game_state_local_closure=False,conditional_global=True,conditional_objects=sorted(["exact_vector_null_guard","original_traits_and_ContainerAllocator_forwarding","initialized_live_allocation_header_and_global_counters","singleton_existing_key_or_reentrant_accounting","no_post_free_access_or_contention"]),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock","synthetic_import:free"],conditional_vector_deallocation_families=True)
    assert len(out)==113 and event_counts=={1:1356,4:1356,5:1356} and paths=={mode:226 for mode in range(8)}
    return out
