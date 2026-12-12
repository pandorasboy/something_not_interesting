"""Verify every concrete Boost functor manager and its exact original
RTTI/string identity. Re-run each pinned native case and compiled verdict."""
import collections,hashlib,json
import boost_functor_managers as bf
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"boost-functor-managers-evidence.json","f231e8bc4270495a59dfd499683b668733e7c23a13686b0dd90818b5ff574530"))
    assert report["elf_sha256"]==bf.mc.lift.SHA and report["source_catalog_artifact"]==bf.CATALOG and report["inspection_artifact"]==bf.INSPECTION
    assert not report["rejected"] and report["native_cases"]==2112
    assert pinned(batch/"compiled-native-result.txt","6b41ae823e4f9cca097cf4cfa2766dcf01f0aa4c666dd4271a7b6efe8579d801").decode().strip()=="88 independent boost-functor-managers models, 2112 conditional native/compiled comparisons"
    lines=pinned(batch/"boost-functor-managers-fixtures.txt","9e0c239fb2e337139ef13e8c78aa501a1378a3738080d39f368577e8f1acf8ee").decode().splitlines()
    assert lines[0]=="gt403-boost-functor-managers-v1" and len(lines)==2113
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<24 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=bf.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows=bf.derive(image,text,symbols,json.loads(pinned(inspection/"scale-family-evidence.json",bf.INSPECT_SHA)))
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==88 and set(evidence)==set(descriptors)
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(24)}
    out={};total_compare=0;total_immutable=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==24 and r["size"]==168==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"] and r["model"]=="BoostFunctorManagersModel::ManageSmallFunctor"
        assert len(r["case_evidence"])==24
        compares=collections.Counter();observed=set();nimm=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=bf.fixture(image,va,raw,d,seed)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            mode=seed//2;assert e["seed"]==seed and e["mode"]==mode and e["fpsr"]==0 and not e["tls"]
            assert e["op"]==(0,1,2,4,3,3,3,3,3,3,5,0xffffffff)[mode]
            observed.add((e["bias"],mode))
            assert e["immutable"]==([[d["tag"]["va"],d["tag_bytes"][0]]] if mode==4 else [])
            nimm+=len(e["immutable"])
            events=e["compare_events"];assert len(events)==int(5<=mode<=9)
            for ev in events:
                assert ev["owner"]==va and ev["site"]==va+140 and ev["plt"]==bf.COMPARE and ev["symbol"]=="strcmp" and ev["tag"]==d["tag_bytes"]
                assert ev["response"]=={5:0,6:0,7:-1,8:-1,9:1}[mode]
                compares[ev["response"]]+=1
        assert observed=={(bias,mode) for bias in (0x40000000,0x140000000) for mode in range(12)}
        assert compares=={-1:4,0:4,1:2} and nimm==2
        total_compare+=sum(compares.values());total_immutable+=nimm
        out[a]=dict(model=r["model"],native_cases=24,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(["initialized_disjoint_small_functor_buffers","exact_specialization_RTTI_and_immutable_type_name","bounded_copy_noop_and_target_queries","unsigned_default_RTTI_query","synthetic_bounded_strcmp"]),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:strcmp"],conditional_boost_functor_managers=True)
    assert len(out)==88 and total_compare==880 and total_immutable==176
    return out
