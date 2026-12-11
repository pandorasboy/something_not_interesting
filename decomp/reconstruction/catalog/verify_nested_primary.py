"""Re-derive and replay exact nested JSON primary-vtable machine roots."""
import hashlib,io,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import nested_primary as np
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,prior_seen):
    report=json.loads(pinned(batch/"coverage.json","d8b17cf8b860436014a7a87f078c514155c480fe1d8ab29ddbc2e92fe5e61d3d"))
    assert report==dict(elf_sha256=np.lift.SHA,source_catalog_artifact=np.CATALOG,inspection_artifact=np.INSPECTION,
        considered=3,lifted=3,closure_functions=6,native_cases_passed=6,semantic_coverage_credit=0,
        classification="conditional_nested_primary_vtable")
    assert pinned(batch/"native-cpp-result.txt","4f09f474205ed22047f3d41fdec06c3263cda0f2a427e637a1fb9b709e5a14c3").decode().strip()=="6 direct native/compiled C++ fixture cases passed"
    image=np.Image(data);assert not image.textrel
    available=np.derive(image,text,symbols)
    rows={v:available[v] for v in np.ROOTS}
    assert not rows.keys()&prior_seen and len(available)==6
    assert json.loads(json.dumps(list(rows.values())))==json.loads(pinned(batch/"manifest.json","18c74ebc2b71bcff3eb07790d37fe787bb4631a9339484a26317b42d9bad745d"))
    assert json.loads(json.dumps([available[v] for v in sorted(available)]))==json.loads(pinned(batch/"closure-manifest.json","f9e139b42531ee5ff6786dbaf5f1f483fa03ec5370ea257f64775bf8f35a3a10"))
    oracle=json.loads(pinned(batch/"native-oracle-functions.json","ac5d4509c5c87948074115f80020765466f63cf6bb857eb94d5b3ed4837be533"))
    assert oracle==[dict(va=v,native_cases_passed=2) for v in np.ROOTS]
    run=np.replay();evidence=[];read_counts={}
    fixtures=io.StringIO();fixtures.write("gt403-call-immutable-fixtures-v1\n")
    for va in rows:
        read_counts[va]=0
        for seed in (0,1):
            diag={};case,reason=run(va,available,seed,diagnostic=diag)
            assert reason is None,(hex(va),seed,reason,diag)
            np.calls.write_fixture(fixtures,va,seed,case)
            initial,_,_,result,root=case
            evidence.append(dict(va=va,seed=seed,bias=root-va,wrapper=initial[0],child=initial[1],
                trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"],return_value=result["registers"][0]))
            read_counts[va]+=len(result["reads"])
    fixtures.write("end 6 0\n")
    assert fixtures.getvalue().encode()==pinned(batch/"call-fixtures.txt","d130f25b86d1cb10c01609ba26470cff5a0cc5f2986dbdbc13835f0bf440edea")
    assert json.loads(json.dumps(evidence))==json.loads(pinned(batch/"nested-primary-evidence.json","d467ff3091dbf52f653fd1089a2382b1684cceaacb9c0dc030ae0248cf72afe9"))
    return dict(roots=rows,closure=set(available),read_counts=read_counts)
