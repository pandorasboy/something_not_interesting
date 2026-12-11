"""Re-derive and replay exact guarded renderer-child machine roots."""
import hashlib,io,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import renderer_child as np
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,prior_seen):
    report=json.loads(pinned(batch/"coverage.json","9e8af4d89de3a3eff5279f8a30f8c3eec2f017cc92aa09b793afd1fb57b35e2f"))
    assert report==dict(elf_sha256=np.lift.SHA,source_catalog_artifact=np.CATALOG,inspection_artifact=np.INSPECTION,
        considered=3,lifted=3,closure_functions=4,native_cases_passed=18,semantic_coverage_credit=0,
        classification="conditional_guarded_renderer_child")
    assert pinned(batch/"native-cpp-result.txt","28ddf3d4dccc523a2801bf7d99fa61404e60134994269af81767d2106d6d7ebe").decode().strip()=="18 direct native/compiled C++ fixture cases passed"
    image=np.Image(data);assert not image.textrel
    available=np.derive(image,text,symbols)
    rows={v:available[v] for v in np.ROOTS}
    assert not rows.keys()&prior_seen and len(available)==4
    assert json.loads(json.dumps(list(rows.values())))==json.loads(pinned(batch/"manifest.json","c7873f8e55763f14cf67bc768f64f9204ee0370dde7ee9fb1ebcd3b477eb57df"))
    assert json.loads(json.dumps([available[v] for v in sorted(available)]))==json.loads(pinned(batch/"closure-manifest.json","3e7229168a323e7d983fac1c03a996130719b46ba68369ebc7b3fbbb760d7218"))
    oracle=json.loads(pinned(batch/"native-oracle-functions.json","2ff295ff6599482cba290a1871bf615672f31838bdcb6d2e1b9ee6cd2dde7c36"))
    assert oracle==[dict(va=v,native_cases_passed=n) for v,(_,_,n) in np.ROOTS.items()]
    run=np.replay();evidence=[];read_counts={}
    fixtures=io.StringIO();fixtures.write("gt403-call-immutable-fixtures-v1\n")
    for va in rows:
        read_counts[va]=0
        for seed in range(np.ROOTS[va][2]):
            diag={};case,reason=run(va,available,seed,diagnostic=diag)
            assert reason is None,(hex(va),seed,reason,diag)
            np.calls.write_fixture(fixtures,va,seed,case)
            initial,_,_,result,root=case
            evidence.append(dict(va=va,seed=seed,bias=root-va,wrapper=initial[0],avatar=initial[1],child=initial[2],
                trace=result["trace"],reads=result["reads"],writes=result["writes"],bindings=result["got"],return_value=result["registers"][0]))
            read_counts[va]+=len(result["reads"])
    fixtures.write("end 12 0\n")
    assert fixtures.getvalue().encode()==pinned(batch/"call-fixtures.txt","20a142d108ce6be58df07d0b49251cf68cc873505fd86f19cd1aed4d4b12aa28")
    assert json.loads(json.dumps(evidence))==json.loads(pinned(batch/"renderer-child-evidence.json","414328feb330d5df75ae8e1584c76e089144215323732978560372e6279b4917"))
    return dict(roots=rows,closure=set(available),read_counts=read_counts,cases={va:n for va,(_,_,n) in np.ROOTS.items()})
