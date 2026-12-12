"""Independently re-derive scalar destructor/disposal descriptors from the
original ELF and pinned rejected bodies. Replay all full native fixtures and
verify both null and nonnull paths, without promoting closure dependencies."""
import hashlib,json,struct
from verify_game_clock_state import pinned
import scalar_state_dispose as sd

def verify(data,text,symbols,batch,prior,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"scalar-state-dispose-evidence.json","edcdbd512b30e139f1cfad2fb62768624635efc961d25d46797306fd0d61d92e"))
    assert report["elf_sha256"]==sd.mc.lift.SHA and report["source_catalog_artifact"]==sd.CATALOG and report["previous_artifact"]==sd.PREVIOUS
    assert not report["rejected"] and report["native_cases"]==1600
    assert pinned(batch/"compiled-native-result.txt","90d618e24229250fb77c61674e704a5881c3302c218e12d14b35a06c60ebfe60").decode().strip()=="50 independent scalar-state-dispose models, 1600 conditional native/compiled comparisons"
    lines=pinned(batch/"scalar-state-dispose-fixtures.txt","3441a90cc79ca176803abf5b4ab1534150fad9a2cf384379d5efb763dbd6853f").decode().splitlines()
    assert lines[0]=="gt403-scalar-state-dispose-v1" and len(lines)==1601
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<32 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=sd.setup(data);assert t==text and syms==symbols
    descriptors,excluded=sd.derive(image,text,symbols,json.loads(pinned(prior/"structural-rejections.json",sd.REJECT_SHA)))
    assert excluded==report["excluded"]==[dict(va=0x1156978,target=0x1156bf0,reason="outside_scalar_nine_thirteen_word_body")]
    evidence={r["va"]:r for r in report["models"]};assert len(evidence)==len(report["models"])==len(descriptors)==50 and set(evidence)==set(descriptors)
    assert sum(d["kind"] for d in descriptors.values())==25
    out={};total_free=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;size=r["size"]
        assert a not in machine_rows and a not in existing and names[a]==r["name"] and r["native_cases"]==32
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="ScalarStateDisposeModel::"+("DisposeEmbedded_" if d["kind"] else "DestroyState_")+f"{va:x}"
        assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=sd.mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size)
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        assert len(r["case_evidence"])==32
        count=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=sd.fixture(image,va,raw,d,seed)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            free=e["heap_import_events"]
            assert len(free)==int(bool(e["result"][-1]))
            assert all(ev["symbol"]=="free" and ev["owner"]==sd.DELETE and ev["site"]==sd.DELETE and ev["plt"]==0x94dac0 and ev["argument"]==e["result"][-1] and ev["response"] is None for ev in free)
            assert {b["symbol"] for b in e["bindings"]}==({"_ZdlPv","free"} if free else set())
            assert len(e["reads"])==8*(1+d["kind"]) and len(e["writes"])==8*len(d["stores"])
            count+=len(free)
        assert count==16
        total_free+=count
        objects=["exact_vtable_relocation_address_points","initialized_scalar_state_owned_pointer","bounded_null_or_nonnull_delete_path"]
        objects+=["concrete_embedded_primary_slot:"+d["owner"]] if d["kind"] else ["standalone_initialized_state:"+d["owner"]]
        out[a]=dict(model=r["model"],native_cases=32,game_state_local_closure=False,conditional_global=False,
            conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"],conditional_state_dispose=True)
    assert len(out)==50 and total_free==800
    return out
