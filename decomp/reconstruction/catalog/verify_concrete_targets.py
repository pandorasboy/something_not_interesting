"""Re-derive and replay exact concrete primary receiver target-set roots."""
import hashlib,io,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import concrete_targets as ct
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,prior_seen):
    report=json.loads(pinned(batch/"coverage.json","95e7bf614ff1070c7359129fb3e14974cff2fa867161e7a91cf697443687d064"))
    assert report==dict(elf_sha256=ct.lift.SHA,source_catalog_artifact=ct.CATALOG,inspection_artifact=ct.INSPECTION,
        considered=2,lifted=2,closure_functions=10,native_cases_passed=14,semantic_coverage_credit=0,
        classification="conditional_concrete_primary_target_set")
    assert pinned(batch/"native-cpp-result.txt","a07be691f3a516a142f75f9f0bcd3ea39635676c3ab40711d5bfec959d884449").decode().strip()=="14 direct native/compiled C++ fixture cases passed"
    image=ct.Image(data);assert not image.textrel
    available=ct.derive(image,text,symbols)
    rows={v:available[v] for v in ct.ROOTS}
    assert not rows.keys()&prior_seen and len(available)==10
    assert json.loads(json.dumps(list(rows.values())))==json.loads(pinned(batch/"manifest.json","20f4cd6639c9b91ff6c42194f83371121e8c8b3d5ea0a0ea21a60ea939016c9a"))
    assert json.loads(json.dumps([available[v] for v in sorted(available)]))==json.loads(pinned(batch/"closure-manifest.json","ee9547a55e4bc5ae29663a77353704404c0cc32105cb40894c08ac77dbb9a01c"))
    oracle=json.loads(pinned(batch/"native-oracle-functions.json","47de744c5d7816bd97ed9474a6b04e4e28133c1a511878a7d8dda46b0cd04c99"))
    assert oracle==[dict(va=v,native_cases_passed=n) for v,(_,n) in ct.ROOTS.items()]
    run=ct.replay();evidence=[];read_counts={}
    fixtures=io.StringIO();fixtures.write("gt403-call-immutable-fixtures-v1\n")
    for va,(_,n) in ct.ROOTS.items():
        read_counts[va]=0
        for seed in range(n):
            case,e=ct.evidence_case(run,va,available,seed)
            ct.calls.write_fixture(fixtures,va,seed,case);evidence.append(e);read_counts[va]+=len(e["reads"])
    fixtures.write("end e 0\n")
    assert fixtures.getvalue().encode()==pinned(batch/"call-fixtures.txt","139085a6570435a1b6eb595893d443fd39c6d6a45bf848e2dd395116401e8b3a")
    assert json.loads(json.dumps(evidence))==json.loads(pinned(batch/"concrete-target-evidence.json","cdfd8ee19afa18c2bb50e54526ed62fe15649c97dd15d2fd7929c93ef3936f74"))
    return dict(roots=rows,closure=set(available),read_counts=read_counts,cases={va:n for va,(_,n) in ct.ROOTS.items()})
