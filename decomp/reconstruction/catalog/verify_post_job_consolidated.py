"""Re-derive and replay all 72 post-catalog-167 roots. The original source
catalog (165) remains pinned for historical derivations; catalog 167 is
independently pinned to exclude previously promoted dynamic starts."""
import collections,csv,hashlib,io,json,struct
from verify_game_clock_state import pinned
import trivial_copy_forwarders as tc
import boost_member_invokers as bi
import game_destructor_chains as gd
import critical_section_constructors as cs
import typed_free_reference_families as tf
af=tc.af
BATCHES=(
 ("boost-member-invokers",bi,21,61,"b2120c67ec609701ae146d53ea32c1e5665b55d06a300c32b8a85603b79119c6","6a3dc96c197f6836bba47402878548a4d91dae91af01ca58181e4f59402066ad","e5e5dbcc4e20413700838b86517f08d2940b1e010953c1a11af88dee396f3e8e"),
 ("game-destructor-chains",gd,13,0,"4391ef90dbb55875e793c174783a46b77bfd7db5046293ba34ad32f20add48f1","311b66f2814994e432403132246a34afb4ce5b5a4a7a95176af8691a337d8615","ddab21e0cf37e703a5f0a888b6849981feff89ba3e37f84513259e5d696977cc"),
 ("critical-section-constructors",cs,2,0,"5699e57981741a4a7569ffdb3777369ab5fcfc0b6ace57978af75734b40a5440","42ef702fdccce2de0c3424c3f4fc49adad7498fcf563e8c7063bffb3c6535bcb","9b11fb98886173e62f4117783cc676ccd5b5698803a9d0f25ca6e395ee536ce6"),
 ("typed-free-reference-families",tf,36,0,"d4022b374a4310088c0e9cfae3ba71bb9d390e7fe601cbef4adce30ff385deb0","539a00b1420266cc23af4ae93b398a3e66e3bb87c8a0d66967779254fa0ba19b","5c4c9a930ec7e82625dd9c8deffc206bbccb2650e9e80b76a3c654c533582666"),
)
def canon(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    baseline=inputs/"post-job-baseline"
    summary=json.loads(pinned(baseline/"catalog-summary.json","af372d08f97cbd16fcf2296992ba2c75193b674413a5c0f9d66ba7e1726b3553"))
    assert summary["elf_sha256"]==tc.lift.SHA and summary["unique_modeled_dynamic_starts"]==27606 and summary["defined_dynamic_starts"]==48120
    current={int(r["elf_va"],16):r for r in csv.DictReader(io.StringIO(pinned(baseline/"native-functions.tsv","dcb31bb8ba7151eacf850831b54dc9c79412810d6d0dcb3e959e2c1c65ea41d4").decode()),delimiter="\t")}
    dep=json.loads(pinned(inputs/"job-game-dependency-inspection"/"job-game-dependency-inspection.json",cs.INSPECT_SHA))
    leaf=json.loads(pinned(inputs/"leaf"/"manifest.json",bi.LEAF_SHA))
    old=gd.bg.current_catalog(inputs/"element-destruction-baseline")
    pa=json.loads(pinned(inputs/"avatar-deleting-families"/"avatar-deleting-families-evidence.json",gd.AV_SHA))
    pb=json.loads(pinned(inputs/"background-vector-delete-families"/"background-vector-delete-families-evidence.json",gd.BG_SHA))
    out={}
    for name,mod,count,rejects,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name
        report=json.loads(pinned(folder/(name+"-evidence.json"),e_sha))
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==tc.CATALOG and report["inspection_artifact"]==af.INSPECTION
        assert report["coverage_credit"]==0 and report["native_cases"]==count*16 and not report["rejected"]
        verdict=f"models={count} comparisons={count*16}" if mod is not tf else f"{count} independent {name} models, {count*16} conditional native/compiled comparisons"
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==verdict
        lines=pinned(folder/(name+"-fixtures.txt"),f_sha).decode().splitlines()
        assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        if mod is bi:
            assert report["leaf_artifact"]==16325867956
            desc,raw,rows,excluded=bi.derive(data,rank,native,leaf)
        elif mod is gd:
            assert report["dependency_artifact"]==16629053523 and report["avatar_artifact"]==16610053827 and report["background_artifact"]==16618729526
            image,desc,raw,rows,shared,excluded=gd.derive(data,rank,native,old,pa,pb,dep)
            assert canon(shared)==report["common"]
            assert all(m["va"]+base in existing for r in (pa,pb) for m in r["models"])
        elif mod is cs:
            assert report["dependency_artifact"]==16629053523
            desc,raw,rows,shared=cs.derive(data,rank,native,dep);excluded=[]
            assert canon(shared)==report["common"] and cs.ROOT+base in machine_rows
        else:
            image,desc,rows,raw,edges,slots,bindings,proof=tf.derive(data,rank,prior,extra,native);excluded=[]
            assert canon(proof)==report["global_proof"] and tf.af.REF+base in existing and tf.af.F+base in existing
        assert canon(excluded)==report["structural_rejections"] and len(excluded)==rejects
        ev={r["va"]:r for r in report["models"]}
        assert len(ev)==len(report["models"])==len(desc)==count and set(ev)==set(desc)
        assert set(fixtures)=={(v,s) for v in desc for s in range(16)}
        stats=collections.Counter()
        for va,r in ev.items():
            d=desc[va];a=va+base;n=native[va];n2=current[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert all(x["defined_symbol"]=="1" and not x["machine_lift"] and not x["semantic_model"] for x in (n,n2))
            assert names[a]==n["name"]==n2["name"]==rows[va]["name"]==r["name"]
            assert r["native_cases"]==16 and r["size"]==len(raw[va])
            assert r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])]
            assert canon(d)==r["descriptor"] and len(r["case_evidence"])==16
            callbacks=[]
            if mod is bi:
                model="BoostMemberInvokersModel::Invoke"
                objects=["synthetic_initialized_typed_member_pointer","zero_this_adjustment","exact_defined_direct_callback_leaf","bounded_constant_field_effects","no_runtime_registration_or_virtual_dispatch_claim"]
                assert all(not x["virtual"] and x["va"]+base in machine_rows for x in d["bindings"])
            elif mod is gd:
                model="GameDestructorChainsModel::Destroy"
                objects=["concrete_primary_destructor_slot_and_zero_offset_RTTI","original_avatar_tree_or_background_sound_closure","bounded_initialized_disjoint_owned_regions","no_terminal_reference_release_or_unwind"]
                callbacks=["synthetic_import:free"]
            elif mod is cs:
                model="CriticalSectionConstructorsModel::Construct"
                objects=["successful_synthetic_pthread_boundary","opaque_four_byte_fixture_response_not_pthread_layout","description_pointer_not_dereferenced","no_synchronization_error_or_lifetime_claim"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init")]
            else:
                model="AllocatorFamiliesModel::FreeReference"
                objects=["null_or_live_disjoint_initialized_allocation_header","original_allocator_accounting_and_reference_reset","existing_singleton_key_or_reentrant_counter","no_real_heap_or_contention"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","free","pthread_mutex_unlock")]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod is bi:
                    vals,actual=bi.fixture(va,d,seed,raw)
                    assert not e["binding"]["virtual"]
                elif mod is gd:vals,actual=gd.fixture(image,va,d,seed,raw,shared)
                elif mod is cs:
                    vals,actual=cs.fixture(va,d,seed,raw,shared)
                    assert [x["id"] for x in e["events"]]==[1,2,3]
                else:
                    vals,actual=tf.af.fixture(va,d,seed,raw,edges,slots,bindings)
                    assert e["trace"].count(tf.af.F)==1 and tf.af.REF not in e["trace"]
                    assert [x[0] for x in e["events"]]==([] if seed//2<2 else [1,4,5])
                    stats["live"]+=int(seed//2>=2)
                assert vals==fixtures[va,seed] and canon(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed
                observed.add((e["bias"],seed//2))
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod is tf,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is tf:assert stats=={"live":432}
        print(f"Verified {count} {name} roots and {count*16} native cases",flush=True)
    assert len(out)==72 and sum(r["native_cases"] for r in out.values())==1152
    return out
