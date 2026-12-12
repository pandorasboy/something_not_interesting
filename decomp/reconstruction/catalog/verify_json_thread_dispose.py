"""Re-derive JSON sentinel/vtable and inherited thread-base evidence from
the authorized ELF. Re-run every pinned case, including exact alias release
order, synthetic free boundaries and nonterminal path restrictions."""
import hashlib,json
import json_cow_dispose as jc
import thread_base_dispose as tb
from verify_game_clock_state import pinned

BATCHES={
 "json":(jc,"json-cow-dispose",3,192,"49b344e306036cf5d53b285be9f48939b6ab17370c45e4a1374e3e4c470f0f5b","31300a709b27c943968949af257d5cc0daa2bd50a86f12b452a849903d49128d","164a8f543465154dced9e8a845d705d19e2096b33b859f4d00a591dd1af4cb47"),
 "thread":(tb,"thread-base-dispose",2,128,"40be3e1e829d71994a000419ab320bc563f3e11d2298ad8741f6f59d5f1de6b3","a83c9e15d8e7f3b34cd9b89f572a1e1f5ae2f5ff991e86e57ea9daaa48f7f983","68cd1d6c3bb00f4b3826f89b7b5c79e6e39345107c87f08944e4e77be51c1e36"),
}
def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing,kind):
    mod,tag,count,cases,eh,fh,ch=BATCHES[kind]
    report=json.loads(pinned(batch/(tag+"-evidence.json"),eh))
    assert report["elf_sha256"]==mod.mc.lift.SHA and report["source_catalog_artifact"]==mod.CATALOG and report["inspection_artifact"]==mod.INSPECTION
    assert not report["rejected"] and report["native_cases"]==cases
    assert pinned(batch/"compiled-native-result.txt",ch).decode().strip()==f"{count} independent {tag} models, {cases} conditional native/compiled comparisons"
    lines=pinned(batch/(tag+"-fixtures.txt"),fh).decode().splitlines()
    assert lines[0]==f"gt403-{tag}-v1" and len(lines)==1+cases
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<64 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=mod.sd.setup(data);assert t==text and syms==symbols
    proof=mod.derive(image,text,symbols,json.loads(pinned(inspection/"long-dispose-evidence.json",mod.INSPECT_SHA)))
    descriptors,raws,rows,selector=proof[:4]
    assert json.loads(json.dumps(selector))==report["selector"]
    if kind=="json":assert json.loads(json.dumps(proof[4]))==report["sentinel"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==count and set(evidence)==set(descriptors)
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(64)}
    out={};total_free=0;total_shared=0;total_cow=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==64 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"] and r["words"]==rows[va]["words"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        if kind=="json":assert r["model"]=="JsonCowDisposeModel::"+jc.ROOTS[va][0]
        else:assert r["model"]=="ThreadBaseDisposeModel::"+("DisposeEmbedded_" if d["kind"] else "DestroyState_")+f"{va:x}"
        assert len(r["case_evidence"])==64
        observed=set();nfree=0;nshared=0;ncow=0;shared_alias=0;cow_alias=0
        for seed,e in enumerate(r["case_evidence"]):
            if kind=="json":vals,actual=mod.fixture(image,va,raw,d,seed,raws,descriptors)
            else:vals,actual=mod.fixture(image,va,raw,d,seed,raws[d["body"]],selector)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["immutable"]
            events=e["heap_import_events"]
            if kind=="json":
                assert e["tls"]==list(range(0x28,0x30))
                assert not set(e["trace"])&set(d["forbidden"])
                if d["kind"]:assert not set(e["trace"])&set(descriptors[jc.TREE]["forbidden"])
                expected=e["result"][385:]
                assert e["result"][384]==len(expected)==len(events)
                shared=e["shared_releases"];cow=e["cow_releases"]
                nshared+=len(shared);ncow+=len(cow)
                shared_alias+=len(shared)>len(set(shared));cow_alias+=len(cow)>len(set(cow))
                observed.add((e["bias"],bool(e["selector_value"])))
            else:
                assert not e["tls"] and not set(e["trace"])&set(d["terminal_sites"])
                assert not e["result"][-1]
                expected=[];nshared+=bool(e["control"])
                observed.add((e["bias"],bool(e["selector_value"]),bool(e["control"])))
            assert [ev["argument"] for ev in events]==expected and len(set(expected))==len(expected)
            assert all(ev["symbol"]=="free" and ev["owner"]==mod.sd.DELETE and ev["site"]==mod.sd.DELETE and ev["plt"]==0x94dac0 and ev["response"] is None for ev in events)
            nfree+=len(events)
        biases=(0x40000000,0x140000000)
        if kind=="json":
            assert observed=={(bias,sel) for bias in biases for sel in (False,True)}
            assert (nfree,nshared,ncow,shared_alias,cow_alias)==((136,88,84,16,8) if d["kind"] else (0,0,40,0,0))
            objects=["exact_relative_sentinel_identity","positive_old_COW_count","successful_TLS_guard","uncontended_decrement"]
            if d["kind"]:objects+=["bounded_acyclic_tree_up_to_three_nodes","nonterminal_shared_owners_including_repeated_aliases","ordered_synthetic_node_free"]
            if d["kind"]<2:objects+=["exact_concrete_RTTI_and_base_vtable",d["owner"]]
        else:
            assert observed=={(bias,sel,ctrl) for bias in biases for sel in (False,True) for ctrl in (False,True)}
            assert (nfree,nshared,ncow)==(0,32,0)
            objects=["exact_base_vtable_and_derived_RTTI","nonterminal_shared_owners","uncontended_atomic_or_plain_decrement",d["owner"]]
        total_free+=nfree;total_shared+=nshared;total_cow+=ncow
        out[a]=dict(model=r["model"],native_cases=64,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"] if nfree else [],conditional_json_cow_dispose=kind=="json",conditional_thread_base_dispose=kind=="thread")
    assert len(out)==count and (total_free,total_shared,total_cow)==((272,176,208) if kind=="json" else (0,64,0))
    return out
