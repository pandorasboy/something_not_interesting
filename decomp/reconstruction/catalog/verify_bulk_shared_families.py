"""Independently rederive every exact family member and its dependency
bindings; replay all 5536 pinned native cases and check compiled verdict."""
import collections,hashlib,json
import bulk_shared_families as bf
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"bulk-shared-families-evidence.json","5a9ab5b861ab3e79549d207e512953bfedfbfdc3d08c0bcc4dce19f229b9e735"))
    assert report["elf_sha256"]==bf.mc.lift.SHA and report["source_catalog_artifact"]==bf.CATALOG and report["inspection_artifact"]==bf.INSPECTION
    assert not report["rejected"] and report["native_cases"]==5536
    assert pinned(batch/"compiled-native-result.txt","1c1b6791cac33f99cd147ffc170bd9af7f4ebe28a2a8f00b554be426bde3a701").decode().strip()=="346 independent bulk-shared-families models, 5536 conditional native/compiled comparisons"
    lines=pinned(batch/"bulk-shared-families-fixtures.txt","4bad4dc3b432c3a22c4d8cfbe82409957cb531c19d8b3dc28256f4bc773796b7").decode().splitlines()
    assert lines[0]=="gt403-bulk-shared-families-v1" and len(lines)==5537
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<16 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=bf.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows,proof=bf.derive(image,text,symbols,json.loads(pinned(inspection/"scale-family-evidence.json",bf.INSPECT_SHA)))
    assert json.loads(json.dumps(proof))==report["tag"]
    assert proof["sha256"]=="8eb7ba359b27735f1bde3a05801bce4a9fca3087717a42bad2dcc0ed8d43c8d4"
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==346 and set(evidence)==set(descriptors)
    assert collections.Counter(d["kind"] for d in descriptors.values())=={0:211,1:135}
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(16)}
    out={};total_compare=0;total_active=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va];kind=d["kind"]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==16 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="BulkSharedFamiliesModel::"+("SmartPtrDispose" if kind else "GetMakeSharedDeleter")
        assert len(r["case_evidence"])==16
        compares=collections.Counter();active=0;biases=set();outcomes=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=bf.fixture(image,va,raw,d,seed,raws,proof)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["kind"]==kind and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            biases.add(e["bias"])
            if kind:
                assert not e["compare_events"] and bf.DECREF+60 not in e["trace"]
                active+=bool(e["control"])
            else:
                assert not e["control"]
                outcomes+=bool(e["result"][-1])
                for event in e["compare_events"]:
                    assert event["owner"]==va and event["site"]==va+60 and event["plt"]==bf.COMPARE and event["symbol"]=="strcmp" and event["tag"]==proof["bytes"]
                    compares[event["response"]]+=1
        assert biases=={0x40000000,0x140000000}
        if kind:
            assert active==12 and not compares and not outcomes
            assert d["atomic_decrement_sha256"]=="6e2b8a8cedd3bfb000697f021872049ff613d45bce05395bc355b436acbf7123"
            objects=["initialized_disjoint_SmartPtr_storage","null_or_surviving_reference_count","exact_original_atomic_exchange_and_decrement","uncontended_no_terminal_virtual_dispatch"]
        else:
            assert compares=={-1:6,0:2,1:4} and not active and outcomes==4
            objects=["exact_immutable_make_shared_type_name","relocation_bound_tag_identity","initialized_type_info_name_field","bounded_null_terminated_name_comparison"]
        total_compare+=sum(compares.values());total_active+=active
        out[a]=dict(model=r["model"],native_cases=16,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:strcmp"] if not kind else [],conditional_bulk_deleter=not kind,conditional_bulk_smartptr=bool(kind))
    assert len(out)==346 and total_compare==2532 and total_active==1620
    return out
