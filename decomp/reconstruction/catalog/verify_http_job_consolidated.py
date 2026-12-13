"""Replay post-catalog-170 default String/HTTP, initialized and copy Facade,
and typed JobUbiservicesCall normal/copy-base construction. Pinned exact
historical source inventories, original instructions, relocations, descriptors,
traces, fixtures and independent compiled verdicts. Never credit shared helpers."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import http_default_construction as hd
import http_async_construction as ha
import facade_construction as fc
import facade_copy_construction as fcc
import job_ubiservices_call_constructors as ju
import job_ubiservices_copy_constructors as juc
import typed_async_storage as ts
import custom_cow_string_families as cow
import custom_string_allocation as sa
import critical_section_constructors as cs
import job_async_constructors as jc
import trivial_copy_forwarders as tc
BATCHES=(
 ("http-default-construction",hd,6,0,"1ef336f408e1dd28e2ad929d7e64ab0d115b4224a0f7b98d6a506a8d9088b163","e92884b7e1c330fbc8fe1992c2ce7688e87193f3675a5b95f828855a04c36161","ad47ad4b60c0e1042b63f4ef0e73ce26446eb030136947b376aa717010c77e14"),
 ("http-async-construction",ha,3,0,"8ecb738e46b1f79daca7d36ca7f35642cac3e0d50ff52b22e07cec2506f87769","d55c938d3b754141f5b07aed761cf787d4cbffc30076c14ad36603f6e976a05c","83445e3a84941a0b34d9aa1a6ccbedc78598a1e8f2952b856afc74ff03c0532b"),
 ("facade-construction",fc,3,0,"46c0451d27d7163e25d70ae62c9540b6a47fc0d8aff8def09800b844b1b75cfb","893a613552a90eca0fde38ca15fa5f7066dc34d364e3004efe5e4d44a5ff8e65","83445e3a84941a0b34d9aa1a6ccbedc78598a1e8f2952b856afc74ff03c0532b"),
 ("job-ubiservices-call-constructors",ju,60,7,"d129951518bd34946a48c27f2ca6ccff3e60f7bbed16f3a7e68f5f53873e4e21","5d921449b6b5edaeaff00ca0696bc1c916f2460dd6ec109d43f7c8c8297ff9fd","bad5ed4c182a54d5b52e0dbc33cf24dd9d630827e4c728b4b62192549224bdd8"),
 ("facade-copy-construction",fcc,1,0,"0bae686c8b2a6e87faee609690e0be540c2d599ff05c4b93c306d92f96a7ce52","fcbccfaa57e621e0ee7cc762f85c945274fa7b8863112b5a2020ac4deb9d4b92","46bc9bb617e7ec52c3f0a647a38e17b47d4259c75e18daff01f51f6e624b19fd"),
 ("job-ubiservices-copy-constructors",juc,7,0,"f85a5d69e511136e96d520ac31dea537ca1713ff2b1e4a680adc4e2111da85b2","43c29add6c2c9e4b5adf44e85ff8f3732acdc12b7c9ed51c75456e7ad91c2041","63003297617c0c5e7cd3f890591fab9131802e1e66ca82be3fb8bac37412becb"),
)
def canon(v):return json.loads(json.dumps(v))
def verify(data,text,symbols,inputs,rank,native,prior,extra,names,base,machine_rows,existing):
    assert hashlib.sha256(data).hexdigest()==tc.lift.SHA
    t,syms=tc.lift.read_elf(data);assert t==text and syms==symbols
    old=cow.current(inputs/"post-job-baseline")
    pre=sa.load168(inputs/"post-string-baseline")
    current_old=ts.current169(inputs/"post-typed-baseline")
    current=hd.current170(inputs/"post-http-baseline")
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
    copy_inspection=load("facade-copy-dependency-inspection","facade-copy-dependency-inspection.json",fcc.COPY_SHA)
    jobhelpers=load("trivial-copy-forwarders","copy-constructor-dependency-inspection.json",jc.ac.INSPECT_SHA)
    copy=load("async-result-copy-families","async-result-copy-families-evidence.json",jc.PRIOR_SHA)
    job=load("job-async-constructors","job-async-constructors-evidence.json","2c09c94ecfa39a52c28b43090f8f4c8c1652fca2b3bcbd0dffa56de2b59748bd")
    wait=load("job-async-wait-constructors","job-async-wait-constructors-evidence.json","9c49496eac96f5b846134edd633d97e77ddfd6165f1d8358f6364e8a0f01d1ce")
    reports={name:load(name,name+"-evidence.json",esh) for name,_,_,_,esh,_,_ in BATCHES}
    http=reports["http-default-construction"];http_async=reports["http-async-construction"];facade=reports["facade-construction"]
    facade_copy=reports["facade-copy-construction"];prior_call=reports["job-ubiservices-call-constructors"]
    args=(data,rank,prior,extra,pre,dep,atomic,prev,alloc,old,strings)
    basic=(*args,typed,current,current_old,leaf,calls)
    extended=(*args,jobdep,mutex,native,leaf,calls,private)
    jobs=(*extended,jobhelpers,copy,job,wait,typed,current,current_old,http,http_async,facade)
    out={}
    for name,mod,count,rejects,esh,fsh,vsh in BATCHES:
        folder=inputs/name;report=reports[name]
        assert report["elf_sha256"]==tc.lift.SHA and report["source_catalog_artifact"]==hd.CATALOG and report["inspection_artifact"]==tc.af.INSPECTION
        assert report["coverage_credit"]==0 and report["native_cases"]==count*16 and not report["rejected"]
        assert pinned(folder/"compiled-native-result.txt",vsh).decode().strip()==f"models={count} comparisons={count*16}"
        lines=pinned(folder/(name+"-fixtures.txt"),fsh).decode().splitlines();assert lines[0]=="gt403-"+name+"-v1" and len(lines)==count*16+1
        fixtures={}
        for line in lines[1:]:
            vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
            assert 0<=seed<16 and (va,seed) not in fixtures
            fixtures[va,seed]=vals
        excluded=[]
        if mod is hd:
            assert report["typed_artifact"]==16638981106
            desc,rows,raw,edges,slots,bindings,proof=hd.derive(*basic)
        elif mod is ha:
            assert report["http_artifact"]==16641985722 and report["private_artifact"]==16635838826 and report["typed_artifact"]==16638981106
            desc,rows,raw,edges,slots,bindings,proof=ha.derive(*extended,typed,current,current_old,http)
        elif mod is fc:
            assert report["http_artifact"]==16641985722 and report["typed_artifact"]==16638981106
            desc,rows,raw,edges,slots,bindings,proof=fc.derive(*basic,http)
        elif mod is fcc:
            assert report["http_artifact"]==16641985722 and report["facade_artifact"]==16658081980 and report["copy_inspection_artifact"]==16658132757
            desc,rows,raw,edges,slots,bindings,proof=fcc.derive(*basic,http,facade,copy_inspection)
        elif mod is ju:
            assert report["wait_artifact"]==16636835979 and report["http_async_artifact"]==16657603299 and report["facade_artifact"]==16658081980
            desc,rows,raw,edges,slots,bindings,proof,excluded=ju.derive(*jobs)
        else:
            assert report["wait_artifact"]==16636835979 and report["http_async_artifact"]==16657603299 and report["facade_copy_artifact"]==16658129824 and report["prior_call_artifact"]==16658264352
            desc,rows,raw,edges,slots,bindings,proof,excluded=juc.derive(*jobs,copy_inspection,facade_copy,prior_call)
            assert set(desc)=={m["va"] for m in prior_call["structural_rejections"]}
            assert all(m["va"]+base in out for m in prior_call["models"])
        assert canon(proof)==report["common"] and canon(excluded)==report["structural_rejections"] and len(excluded)==rejects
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
            callbacks=["synthetic_import:"+x for x in ("pthread_mutex_lock","malloc","memset","pthread_mutex_unlock")]
            objects=["bounded_successful_allocator_accounting","original_empty_String_representation","no_real_heap_or_unwind"]
            if mod is hd:
                model="HttpDefaultConstructionModel::"+("EmptyRep","Content","String","Header","Response","Storage")[d["kind"]]
                if d["kind"]<2:callbacks=[]
                objects+=["exact_zero_count_sentinel","empty_StringKeyMap_and_null_HttpEntity","concrete_RTTI_and_primary_vptr"]
            elif mod is ha:
                model="HttpAsyncConstructionModel::"+("ConstructComplete","ConstructBase","Forward")[d["role"]]
                objects+=["six_original_allocations","concrete_HttpResponse_storage_and_atomic_adoption","empty_private_Vector_and_Map","no_network_activity"]
            elif mod is fc:
                model="FacadeConstructionModel::"+("GetInitializedClient","NullPopulationsHeader","Construct")[d["kind"]]
                if d["kind"]==0:callbacks=[]
                objects+=["initialized_ProfileClient","null_populations_header","initialized_synthetic_singleton","positive_nonoverflowing_refcounts","no_lazy_client_creation"]
            elif mod is fcc:
                model="FacadeCopyConstructionModel::Construct"
                objects+=["source_Facade_and_SessionInfo_copy","population_refresh_from_original_singleton","initialized_ProfileClient","null_populations_header","positive_nonoverflowing_refcounts","no_lazy_client_creation"]
            else:
                model=("JobUbiservicesCallConstructorsModel" if mod is ju else "JobUbiservicesCopyConstructorsModel")+"::Construct"
                objects+=["exact_typed_JobAsyncWait_base","concrete_primary_RTTI_and_nonvirtual_Facade_base_offset","both_Job_Step_paths","eleven_disjoint_original_allocations","two_initialized_private_states","null_HttpRequest_and_RestErrorHandler_owners","initialized_ProfileClient_and_singleton","null_populations_header","positive_nonoverflowing_refcounts","no_network_activity_or_lazy_client_creation"]
                if mod is juc:objects+=["source_Facade_and_SessionInfo_copy","population_refresh_from_original_singleton"]
            if mod in (ha,ju,juc):
                callbacks+=["synthetic_import:"+x for x in ("strlen","memcpy","pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init")]
                objects+=["synthetic_opaque_pthread_init_response","no_live_synchronization"]
            assert r["model"]==model
            observed=set()
            for seed,e in enumerate(r["case_evidence"]):
                vals,actual=mod.fixture(va,d,seed,raw,edges,slots,bindings)
                assert vals==fixtures[va,seed] and canon(actual)==e,(name,hex(va),seed)
                assert e["seed"]==seed;observed.add((e["bias"],seed//2))
                if mod is hd:assert len(e["events"])==4*int(d["kind"]>=2)
                elif mod is fc:assert len(e["events"])==4*int(d["kind"]!=0)
                elif mod is fcc:assert len(e["events"])==4
                elif mod is ha:assert len(e["events"])==24 and len(e["pthread_events"])==3
                else:
                    assert len(e["events"])==44 and len(e["pthread_events"])==6 and len(e["copy_events"])==len(e["length_events"])==2
                    default_steps+=int(e["default_step"])
            assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(8)}
            out[a]=dict(model=model,native_cases=16,game_state_local_closure=False,conditional_global=True,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=callbacks,**{"conditional_"+name.replace("-","_"):True})
        if mod in (ju,juc):assert default_steps==6*count
        print(f"Verified {count} {name} roots and {count*16} native cases",flush=True)
    assert len(out)==80 and sum(r["native_cases"] for r in out.values())==1280
    return out
