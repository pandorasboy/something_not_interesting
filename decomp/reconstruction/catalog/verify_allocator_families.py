"""Re-derive every exact allocator root, active original dependencies,
nonexported FDE extents and global relocation identities; replay the pinned
differential fixtures with exact ordered synthetic heap/lock events."""
import collections,hashlib,json
import allocator_families as af
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,closure,fde,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"allocator-families-evidence.json","2f65fc13215f126daa8678d4cba1db529847fa52ff63ade943ae04f1b1a4a1b3"))
    assert report["elf_sha256"]==af.lift.SHA and report["source_catalog_artifact"]==af.CATALOG and report["inspection_artifact"]==af.INSPECTION
    assert not report["rejected"] and report["native_cases"]==9664
    assert pinned(batch/"compiled-native-result.txt","8cfdb5d24314c1588e731264dfccb3fcff0d4e0813604eb3d81d810a27214f5b").decode().strip()=="604 independent allocator-families models, 9664 conditional native/compiled comparisons"
    lines=pinned(batch/"allocator-families-fixtures.txt","e806ae0a0968a66e9f2abd5f24a3df675912f1d8f44ae30c117280fa0885b6b6").decode().splitlines()
    assert lines[0]=="gt403-allocator-families-v1" and len(lines)==9665
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<16 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    t,syms=af.lift.read_elf(data);assert t==text and syms==symbols
    image,desc,rows,raw,edges,slots,bindings,proof=af.derive(data,json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA)),
        json.loads(pinned(closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)),json.loads(pinned(fde/"allocator-fde-evidence.json",af.FDE_SHA)))
    assert proof==report["global_proof"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(desc)==604 and set(evidence)==set(desc)
    assert collections.Counter(d["kind"] for d in desc.values())=={0:398,1:203,2:1,3:1,4:1}
    assert set(fixtures)=={(va,seed) for va in desc for seed in range(16)}
    out={};event_counts=collections.Counter();paths=collections.Counter()
    for va,r in evidence.items():
        d=desc[va];a=va+base;kind=d["kind"];alloc=kind in (0,2)
        assert a not in machine_rows and a not in existing and names[a]==r["name"]
        if "name" in rows[va]:assert r["name"]==rows[va]["name"]
        assert r["native_cases"]==16 and r["size"]==len(raw[va]) and r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="AllocatorFamiliesModel::"+("AllocateWrapper","DeallocateWrapper","Allocate","Free","FreeReference")[kind]
        assert len(r["case_evidence"])==16
        observed=set()
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=af.fixture(va,d,seed,raw,edges,slots,bindings)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            mode=seed//2;assert e["seed"]==seed and e["kind"]==kind and e["mode"]==mode and not set(e["trace"])&af.FORBIDDEN
            observed.add((e["bias"],mode))
            events=e["events"];ids=[ev[0] for ev in events]
            assert ids==([] if mode<2 else [1,2,5] if alloc and mode==2 else [1,2,3,5] if alloc else [1,4,5])
            if events:
                assert events[0]==[1,e["bias"]+af.MUTEX,0,0,0] and events[-1]==[5,e["bias"]+af.MUTEX,0,0,0]
            if alloc and mode>=2:
                size,align,heap=vals[4],vals[6],vals[9]
                assert events[1]==[2,24+align+size,0,0,heap if mode>=3 else 0]
                if mode>=3:
                    ptr=(heap+24+align-1)&-align
                    assert events[2]==[3,ptr-24,0,24,ptr-24] and e["result"][0]==ptr
                else:assert e["result"][0]==0
            elif not alloc and mode>=2:assert events[1]==[4,vals[9],0,0,0]
            event_counts.update(ids);paths[(alloc,mode)]+=1
        assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
        objects=["bounded_initialized_allocation_header_and_global_counters","exact_original_lock_and_accounting_closure","singleton_existing_key_or_reentrant_accounting","no_insert_erase_unwind_or_contention"]
        objects+=["valid_power_of_two_alignment","zero_or_failed_or_successful_synthetic_allocation"] if alloc else ["null_or_initialized_live_allocation","no_post_free_access"]
        if kind==0:objects.append("low_32_bit_size_and_forced_zero_type")
        if kind==4:objects.append("pointer_reference_cleared")
        out[a]=dict(model=r["model"],native_cases=16,game_state_local_closure=False,conditional_global=True,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:pthread_mutex_lock","synthetic_import:pthread_mutex_unlock"]+(["synthetic_import:malloc","synthetic_import:memset"] if alloc else ["synthetic_import:free"]),conditional_allocator_families=True)
    assert len(out)==604 and event_counts=={1:7248,2:4788,3:3990,4:2460,5:7248}
    assert paths=={(alloc,mode):(798 if alloc else 410) for alloc in (True,False) for mode in range(8)}
    return out
