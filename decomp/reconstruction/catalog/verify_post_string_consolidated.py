"""Replay post-catalog-168 allocator/ownership, concrete game and shared
constructor families. Independently pinned historical source inventories,
exact original words, descriptor and fixture re-derivation, compiled verdicts.
FDE or previously modeled closure-only bodies are never counted."""
import json,hashlib,struct
from verify_game_clock_state import pinned
import root_delete_chains as rd
import custom_cow_string_families as cow
import custom_string_allocation as sa
import surface_construction as sc
import string_error_constructors as se
import async_private_construction as ap
import job_async_wait_constructors as jw
import critical_section_constructors as cs
import job_async_constructors as jc
import trivial_copy_forwarders as tc
BATCHES=(
 ("root-delete-chains",rd,2,34,16623257169,"13ab65456d6769ec1cc23c95027fef1d31bcfb66048b390b94e70b81396bf717","735e5ef03207f5ef826bc05dcc3a8d8be94a3221b75fd86c89617c1cd7482130","9b11fb98886173e62f4117783cc676ccd5b5698803a9d0f25ca6e395ee536ce6"),
 ("custom-cow-string-families",cow,6,0,16630392296,"53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c","57c2bbc78f5a886203270bd6afa7b46674ea68f075aaf96689c41fe08519aefd","ad47ad4b60c0e1042b63f4ef0e73ce26446eb030136947b376aa717010c77e14"),
 ("custom-string-allocation",sa,6,0,16634629881,"4ae246b7a2b5fde47c57c5ba4e7b746763d3ce08855e8e7cca8add974e6120dc","f456b4fd4f2462ee73d1b79c8ff795fefa9539eb5eca693a71506722c7cb23f6","ad47ad4b60c0e1042b63f4ef0e73ce26446eb030136947b376aa717010c77e14"),
 ("surface-construction",sc,4,0,16634629881,"b51d056a8a29a8d1dd3e5b179a5d454078fedcee3157e2209b3039e8ad31fe47","2a4b3eaa2d27dfff409844b9e7b3a3b1487b9479287c1341ec1fb56a91974f5f","6bec2d9ee53a44b94ee8c9069473c563bd51033998ff0a8f814b069d0b8258ad"),
 ("string-error-constructors",se,2,0,16634629881,"13383a0220d91a24c649ae83acb6f0ce998ae707f85600e1962c20a2a8b30b46","ec464bdec6ad0207cf1de5980145f760d0dd40cf06eef931ef0779bbf5b5c550","9b11fb98886173e62f4117783cc676ccd5b5698803a9d0f25ca6e395ee536ce6"),
 ("async-private-construction",ap,2,0,16634629881,"550eb29c1f07c635b312b39e5cf94a704b005ae60f1f78b4342f04382e479949","a060a0636f808ffae46b160c1722db8d32d859148fa7b8c52b39cbb806e52e3d","9b11fb98886173e62f4117783cc676ccd5b5698803a9d0f25ca6e395ee536ce6"),
 ("job-async-wait-constructors",jw,67,0,16634629881,"9c49496eac96f5b846134edd633d97e77ddfd6165f1d8358f6364e8a0f01d1ce","82de8e44a5db896344e41955b5a84b862171a2aabd33c7e81da6d8dc5b55c8e8","971f9a145f0feb1250fa6d1377956d00221f6cbca87a7ca5481d7b564aa685e9"),
)
def canon(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    old=cow.current(inputs/"post-job-baseline")
    current=sa.load168(inputs/"post-string-baseline")
    dep=json.loads(pinned(inputs/"string-surface-dependency-inspection"/"string-surface-dependency-inspection.json",cow.INSPECT_SHA))
    atomic=json.loads(pinned(inputs/"string-cow-atomic-inspection"/"string-cow-atomic-inspection.json",cow.ATOMIC_SHA))
    jobdep=json.loads(pinned(inputs/"job-game-dependency-inspection"/"job-game-dependency-inspection.json",cs.INSPECT_SHA))
    mutex=json.loads(pinned(inputs/"critical-section-constructors"/"critical-section-constructors-evidence.json","5699e57981741a4a7569ffdb3777369ab5fcfc0b6ace57978af75734b40a5440"))
    leaf=json.loads(pinned(inputs/"leaf"/"manifest.json","4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303"))
    calls=json.loads(pinned(inputs/"calls"/"closure-manifest.json","b8a8048ed388327a7a8d7d6f9fe0b241b4ba0ecf18df325f4469aec02b2a6699"))
    jobhelpers=json.loads(pinned(inputs/"trivial-copy-forwarders"/"copy-constructor-dependency-inspection.json",jc.ac.INSPECT_SHA))
    copy=json.loads(pinned(inputs/"async-result-copy-families"/"async-result-copy-families-evidence.json",jc.PRIOR_SHA))
    job=json.loads(pinned(inputs/"job-async-constructors"/"job-async-constructors-evidence.json","2c09c94ecfa39a52c28b43090f8f4c8c1652fca2b3bcbd0dffa56de2b59748bd"))
    reports={name:json.loads(pinned(inputs/name/(name+"-evidence.json"),e_sha)) for name,_,_,_,_,e_sha,_,_ in BATCHES}
    prev=reports["custom-cow-string-families"];allocation=reports["custom-string-allocation"];strings=reports["string-error-constructors"];private=reports["async-private-construction"]
    args=(data,rank,prior,extra,current,dep,atomic,prev,allocation,old,strings,jobdep,mutex,native,leaf,calls)
    out={}
    for name,mod,count,rejects,source,e_sha,f_sha,v_sha in BATCHES:
        folder=inputs/name;report=reports[name]
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==source and report["inspection_artifact"]==tc.af.INSPECTION
        assert report["coverage_credit"]==0 and report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",v_sha).decode().strip()==f"models={count} comparisons={count*16}"
        fname="root_delete_chains-fixtures.txt" if mod is rd else name+"-fixtures.txt"
        lines=pinned(folder/fname,f_sha).decode().splitlines();assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        excluded=[]
        if mod is rd:
            image,desc,rows,raw,edges,slots,bindings,proof,excluded=rd.derive(data,rank,prior,extra,native,jobdep,mutex)
            assert canon(proof)==report["global_proof"] and report["dependency_artifact"]==16629053523 and report["mutex_artifact"]==16633620466
        elif mod is cow:
            desc,raw,rows,proof=cow.derive(data,rank,old,dep,atomic)
            assert canon(proof)==report["common"] and report["dependency_artifact"]==16633439468 and report["atomic_artifact"]==16633852276
        elif mod is sa:
            desc,rows,raw,edges,slots,bindings,proof=sa.derive(data,rank,prior,extra,current,dep,atomic,prev,old)
            assert canon(proof)==report["common"] and report["previous_artifact"]==16634008475
        elif mod is sc:
            desc,raw,rows,proof=sc.derive(data,rank,current,dep,old)
            assert canon(proof)==report["common"] and report["dependency_artifact"]==16633439468
        elif mod is se:
            desc,rows,raw,edges,slots,bindings,proof=se.derive(data,rank,prior,extra,current,dep,atomic,prev,allocation,old)
            assert canon(proof)==report["common"] and report["allocation_artifact"]==16635646208
        elif mod is ap:
            desc,rows,raw,edges,slots,bindings,proof=ap.derive(*args)
            assert canon(proof)==report["common"] and report["strings_artifact"]==16635912373 and report["mutex_artifact"]==16633620466
        else:
            desc,rows,raw,edges,slots,bindings,proof,excluded=jw.derive(*args,private,jobhelpers,copy,job)
            assert canon(proof)==report["common"] and report["private_artifact"]==16635838826 and report["job_artifact"]==16627732884
        assert canon(excluded)==report["structural_rejections"] and len(excluded)==rejects
        ev={r["va"]:r for r in report["models"]}
        assert len(ev)==len(report["models"])==len(desc)==count and set(ev)==set(desc)
        assert set(fixtures)=={(v,s) for v in desc for s in range(16)}
        default_steps=0
        for va,r in ev.items():
            d=desc[va];a=va+base;n=current[va]
            assert a not in machine_rows and a not in existing and a not in out
            assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert names[a]==n["name"]==rows[va]["name"]==r["name"] and r["native_cases"]==16 and r["size"]==len(raw[va])
            assert r["body_sha256"]==hashlib.sha256(raw[va]).hexdigest()==rows[va]["body_sha256"]
            assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])]
            assert canon(d)==r["descriptor"] and len(r["case_evidence"])==16
            callbacks=[]
            if mod is rd:
                model="RootDeleteChainsModel::"+("DestroyCriticalOwner" if d["auto"] else "Delete")
                objects=["null_or_live_initialized_disjoint_allocation","exact_stack_local_reference_reset","concrete_CriticalSection_no_object_write_destructor","no_pthread_lifetime_or_real_heap"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","free","pthread_mutex_unlock")]
            elif mod is cow:
                model="CustomCowStringFamiliesModel::"+("Retain","Grab","Copy","ConstructInternalContent","DisposeNonterminal","DestroyNonterminal")[d["kind"]]
                objects=["exact_empty_rep_symbol_initialized_overlay","bounded_nonnegative_COW_counts","nonterminal_release","synthetic_pthread_create_presence_selector","no_concurrent_or_terminal_equivalence"]
            elif mod is sc:
                model="SurfaceConstructionModel::"+("Allocate","ConstructControl","ConstructSurface","ConstructSurfaceAnim")[d["kind"]]
                objects=["concrete_RTTI_and_vtable_identity","bounded_successful_new","initialized_disjoint_control_storage","nonterminal_replacement_only","no_GPU_or_unwind"]
                callbacks=["synthetic_import:malloc"]
            elif mod is sa:
                model="CustomStringAllocationModel::"+("Create","Destroy","SetLength","ConstructRange","ConstructRangeAux","ConstructCString")[d["kind"]]
                objects=["small_successful_allocation","exact_empty_rep_and_terminal","disjoint_bounded_copies","original_allocator_accounting","no_page_growth_or_unwind"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","malloc","memset","free","pthread_mutex_unlock","strlen","memcpy")]
            elif mod is se:
                model="StringErrorConstructorsModel::"+("ConstructString","ConstructErrorDetails")[d["kind"]]
                objects=["bounded_terminated_or_null_source","exact_immutable_ErrorDetails_literal","original_COW_and_SmartPtr_adoption","nonterminal_temporary_release","no_unwind"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","malloc","memset","pthread_mutex_unlock","strlen","memcpy")]
            else:
                model="AsyncPrivateConstructionModel::"+("ConstructBase" if d["kind"] else "ConstructPrivate") if mod is ap else "JobAsyncWaitConstructorsModel::Construct"
                objects=["concrete_RTTI_and_vptr_stores","original_bounded_allocator_accounting","empty_Vector_and_self_linked_Map","null_SmartPtr_exchange_and_outer_adoption","synthetic_opaque_pthread_init_response","nonterminal_COW_release","no_live_synchronization_or_unwind"]
                if mod is jw:objects+=["both_default_and_explicit_Job_Step_paths","exact_typed_JobAsync_base","null_wait_Step","no_PMF_invocation"]
                callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","malloc","memset","pthread_mutex_unlock","strlen","memcpy","pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init")]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                if mod in (cow,sc):vals,actual=mod.fixture(va,d,seed,raw,proof)
                else:vals,actual=mod.fixture(va,d,seed,raw,edges,slots,bindings)
                assert vals==fixtures[va,seed] and canon(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed;observed.add((e["bias"],seed//2))
                if mod in (ap,jw):assert len(e["pthread_events"])==3 and len(e["events"])==(16 if mod is jw or d["kind"] else 12)
                if mod is jw:default_steps+=int(e["default_step"])
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=mod in (rd,cow,sa,se,ap,jw),conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod is jw:assert default_steps==402
        print(f"Verified {count} {name} roots and {count*16} native cases",flush=True)
    assert len(out)==89 and sum(r["native_cases"] for r in out.values())==1424
    return out
