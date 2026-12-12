"""Verify the independently compiled typed storage and allocating families
against actual catalog 169 and exact historical dependency pins. No duplicate
credit for inner scalar machine bodies, shared base or closure helpers."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import typed_async_storage as ts
import typed_async_construction as ta
import typed_async_dependency_inspection as ti
import custom_cow_string_families as cow
import custom_string_allocation as sa
import critical_section_constructors as cs
import trivial_copy_forwarders as tc
BATCHES=(
 ("typed-async-storage",ts,44,"ca0c6192abb91620631b5acf601afe264c537af5f8ab73b861b3fb049029cf59","d218d71713ff4d79e451dd16a63cea7fe5b6490234d7a3aaa5dbceac5f85a2cf","dabebd853009fcfbc49bca39e5c8e8c2d5dd05f7d9c78737dfd969b08d144321"),
 ("typed-async-construction",ta,93,"d8f31400dc8cbe58db6df49393f7bb6bee48dcdd978228260adebbee4a03495e","bc290fd6f5fd10a51b4b445a15811e1fe3f51dd0c9359acf555af430087c1b5a","d6d6f6d181e446fbad4a1bd27cb5e1666058f2de75c92973e93a816c0ac8e452"),
)
def canon(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    old=cow.current(inputs/"post-job-baseline")
    pre=sa.load168(inputs/"post-string-baseline")
    current=ts.current169(inputs/"post-typed-baseline")
    def load(folder,name,sha):return json.loads(pinned(inputs/folder/name,sha))
    dep=load("string-surface-dependency-inspection","string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    atomic=load("string-cow-atomic-inspection","string-cow-atomic-inspection.json",cow.ATOMIC_SHA)
    jobdep=load("job-game-dependency-inspection","job-game-dependency-inspection.json",cs.INSPECT_SHA)
    mutex=load("critical-section-constructors","critical-section-constructors-evidence.json","5699e57981741a4a7569ffdb3777369ab5fcfc0b6ace57978af75734b40a5440")
    leaf=load("leaf","manifest.json","4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303")
    calls=load("calls","closure-manifest.json","b8a8048ed388327a7a8d7d6f9fe0b241b4ba0ecf18df325f4469aec02b2a6699")
    prev=load("custom-cow-string-families","custom-cow-string-families-evidence.json","53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c")
    alloc=load("custom-string-allocation","custom-string-allocation-evidence.json","4ae246b7a2b5fde47c57c5ba4e7b746763d3ce08855e8e7cca8add974e6120dc")
    strings=load("string-error-constructors","string-error-constructors-evidence.json","13383a0220d91a24c649ae83acb6f0ce998ae707f85600e1962c20a2a8b30b46")
    private=load("async-private-construction","async-private-construction-evidence.json","550eb29c1f07c635b312b39e5cf94a704b005ae60f1f78b4342f04382e479949")
    typed=load("typed-async-dependency-inspection","typed-async-dependency-inspection.json",ts.TYPED_SHA)
    reports={name:load(name,name+"-evidence.json",esh) for name,_,_,esh,_,_ in BATCHES}
    storage=reports["typed-async-storage"];out={}
    for name,mod,count,esh,fsh,vsh in BATCHES:
        folder=inputs/name;report=reports[name]
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==ti.CATALOG and report["inspection_artifact"]==tc.af.INSPECTION
        assert report["typed_artifact"]==16638981106 and report["coverage_credit"]==0 and report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",vsh).decode().strip()==f"models={count} comparisons={count*16}"
        lines=pinned(folder/(name+"-fixtures.txt"),fsh).decode().splitlines();assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is ts:
            desc,raw,rows,proof,excluded=ts.derive(data,rank,current,typed,leaf,calls)
            for s in proof["scalar_closure_only"]:
                assert s["va"]+base in machine_rows and s["va"]+base not in out
        else:
            assert report["storage_artifact"]==16638609050 and report["private_artifact"]==16635838826
            desc,rows,raw,edges,slots,bindings,proof,excluded=ta.derive(data,rank,prior,extra,pre,dep,atomic,prev,alloc,old,strings,jobdep,mutex,native,leaf,calls,private,typed,current,storage)
            assert all(m["va"]+base in out for m in storage["models"])
        assert canon(proof)==report["common"] and canon(excluded)==report["structural_rejections"] and len(excluded)==23
        ev={r["va"]:r for r in report["models"]}
        assert len(ev)==len(report["models"])==len(desc)==count and set(ev)==set(desc)
        assert set(fixtures)=={(v,s) for v in desc for s in range(16)}
        for va,r in ev.items():
            d=desc[va];a=va+base;n=current[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert names[a]==n["name"]==rows[va]["name"]==r["name"] and r["native_cases"]==16 and r["size"]==len(raw[va])
            assert r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])]
            assert canon(d)==r["descriptor"] and len(r["case_evidence"])==16
            objects=["exact_concrete_RTTI_and_primary_vptr","original_stateless_allocator_container_initialization","empty_typed_storage_only","no_arbitrary_element_lifetime_or_unwind"]
            callbacks=[]
            if mod is ts:
                model="TypedAsyncStorageModel::"+("Vector" if d["value_kind"]==3 else "BitVector" if d["value_kind"]==4 else "Map")
            else:
                model="TypedAsyncConstructionModel::"+("ConstructResult","Forward")[d["role"]]
                if d["value_kind"]>=3:assert d["storage"]+base in out
                else:assert d["storage"]+base in machine_rows
                objects+=["original_five_allocation_accounting","original_ErrorDetails_COW_and_CriticalSection","exact_typed_atomic_adoption","synthetic_opaque_pthread_init_response","no_live_synchronization_or_real_heap"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","malloc","memset","pthread_mutex_unlock","strlen","memcpy","pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init")]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is ts:
                    vals,actual=ts.fixture(va,d,seed,raw,proof)
                    assert not e["reads"]
                else:
                    vals,actual=ta.fixture(va,d,seed,raw,edges,slots,bindings)
                    assert len(e["pthread_events"])==3 and len(e["events"])==20 and e["trace"].count(d["storage"])==1
                assert vals==fixtures[va,seed] and canon(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed;observed.add((e["bias"],seed//2))
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod is ta,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        print(f"Verified {count} {name} roots and {count*16} native cases",flush=True)
    assert len(out)==137 and sum(r["native_cases"] for r in out.values())==2192
    return out
