"""Re-derive original nonterminal state/inline disposal proof and replay
every pinned fixture; no promotion of terminal paths or closure dependencies."""
import hashlib,json
import shared_state_dispose as sh
import inline_shared_dispose as il
from verify_game_clock_state import pinned

BATCHES={
 "shared":(sh,"shared-state-dispose",4,256,"54330e64ab3575d2870ae9b10871b3d0639757922d7ad9f42844696750209981","c4d4d9797a334d9e03865ac39542713d53f986e81844c3c4956c6a72a7770511","e3efcdb9a85f164bbf7b087d2a4cb6f6ca5ae9f3c821ae572fbdae67daaa62fd"),
 "inline":(il,"inline-shared-dispose",2,128,"ab05a73330162e72048c8ffd22260466d55c2aa1804f5b22b7fa9d59a3b94144","8d88822af8e3aaed8b81321e01010c5e4f85ebfe3f06bc7b746e57ed7f710ac8","2e5f49b33d914fb84f5f51befe74309b7a55e780e9f2ff1c6cefc01a6f45f3e8"),
}
def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing,kind):
    mod,tag,count,cases,eh,fh,ch=BATCHES[kind]
    report=json.loads(pinned(batch/(tag+"-evidence.json"),eh))
    assert report["elf_sha256"]==sh.mc.lift.SHA and report["source_catalog_artifact"]==mod.CATALOG and report["inspection_artifact"]==mod.INSPECTION
    assert not report["rejected"] and report["native_cases"]==cases
    assert pinned(batch/"compiled-native-result.txt",ch).decode().strip()==f"{count} independent {tag} models, {cases} conditional native/compiled comparisons"
    lines=pinned(batch/(tag+"-fixtures.txt"),fh).decode().splitlines()
    assert lines[0]==f"gt403-{tag}-v1" and len(lines)==1+cases
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<64 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=sh.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows,selector=mod.derive(image,text,symbols,json.loads(pinned(inspection/"long-dispose-evidence.json",mod.INSPECT_SHA)))
    assert json.loads(json.dumps(selector))==report["selector"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==count and set(evidence)==set(descriptors)
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(64)}
    out={};total_free=0;total_release=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==64 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"] and r["words"]==rows[va]["words"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        if kind=="shared":
            assert r["model"]=="SharedStateDisposeModel::"+("DisposeEmbedded_" if d["kind"] else "DestroyState_")+f"{va:x}"
        else:assert r["model"]=="InlineSharedDisposeModel::"+il.ROOTS[va][0]
        assert len(r["case_evidence"])==64
        observed=set();nfree=0;releases=0
        for seed,e in enumerate(r["case_evidence"]):
            if kind=="shared":vals,actual=mod.fixture(image,va,raw,d,seed,raws[d["body"]],selector)
            else:vals,actual=mod.fixture(image,va,raw,d,seed)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            assert not set(e["trace"])&set(d["terminal_sites"])
            free=e["heap_import_events"];expected=e["result"][-1]
            assert [ev["argument"] for ev in free]==([expected] if expected else [])
            assert all(ev["symbol"]=="free" and ev["owner"]==sh.sd.DELETE and ev["site"]==sh.sd.DELETE and ev["plt"]==0x94dac0 and ev["response"] is None for ev in free)
            nfree+=len(free)
            if kind=="shared":
                observed.add((e["bias"],bool(e["selector_value"]),bool(e["control"]),bool(e["owned"])))
                releases+=bool(e["control"])
            else:
                observed.add((e["bias"],bool(e["selector_value"]),len(e["active_controls"])))
                releases+=sum(bool(k) for k in e["active_controls"])
        biases=(0x40000000,0x140000000)
        if kind=="shared":
            assert observed=={(bias,sel,ctrl,owned) for bias in biases for sel in (False,True) for ctrl in (False,True) for owned in ((False,True) if d["owned"] else (False,))}
            assert releases==32 and nfree==(32 if d["owned"] else 0)
        else:
            assert observed=={(bias,sel,n) for bias in biases for sel in (False,True) for n in (range(4) if d["kind"] else (1,))}
            assert releases==(64 if d["kind"] else 40) and nfree==(56 if d["kind"] else 0)
        total_free+=nfree;total_release+=releases
        objects=["exact_vtable_relocation","initialized_surviving_shared_owners","uncontended_original_reference_count_decrement","no_terminal_virtual_release",d["owner"]]
        if kind=="inline" and d["kind"]:objects.append("bounded_zero_to_three_handle_vector")
        out[a]=dict(model=r["model"],native_cases=64,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"] if nfree else [],conditional_shared_state_dispose=kind=="shared",conditional_inline_shared_dispose=kind=="inline")
    assert len(out)==count and total_free==(64 if kind=="shared" else 56) and total_release==(128 if kind=="shared" else 104)
    return out
