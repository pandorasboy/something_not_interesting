"""Independently replay the pinned FP argument / primary-vtable clock batch."""
import hashlib,json,struct
from verify_game_clock_state import pinned,mc,gs
import clock_extension as ce

def verify(data,text,symbols,batch,names,base,machine_rows):
    report=json.loads(pinned(batch/"clock-extension-evidence.json","ae09549d58b38a433357f008668b41d5603507be45b27d62797b83a332d6df6b"))
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==ce.CATALOG==16500551893
    assert report["inspection_artifact"]==ce.INSPECTION and not report["rejected"] and not report["rejected_tables"]
    assert report["native_cases"]==96 and ce.CASES==32
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==3 and set(evidence)==set(ce.ROOTS)
    assert pinned(batch/"compiled-native-result.txt","4b6b71cb5e4ef6f983fe0a778dbb3724c40ba8d822b5ed4b1c516e8b6b8065cb").decode().strip()=="3 independent clock-extension models, 96 native/compiled comparisons"
    lines=pinned(batch/"clock-extension-fixtures.txt","ec089aeb4c80eec8f2c9ea10eb2b304e0cc261d526f2391c1ae9f4aec14dcc15").decode().splitlines()
    assert lines[0]=="gt403-clock-extension-v1" and len(lines)==97
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert va in evidence and 0<=seed<32 and (va,seed) not in fixtures
        fixtures[va,seed]=vals
    image=mc.Image(data);assert not image.textrel
    binding=gs.global_binding(image);assert binding==report["global_binding"] and binding["symbol"]["name"]=="g_pApp"
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    tables,rejected=ce.duration_tables(image,symbols)
    assert not rejected and len(tables)==11 and tables==report["duration_tables"]
    table_by_target={t["slot"]["target_va"]:t for t in tables}
    result={}
    for va,r in evidence.items():
        a=va+base;name,kind=ce.ROOTS[va];size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==32
        assert r["model"]=="ClockExtensionModel::"+name and {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size)
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
        assert len(r["case_evidence"])==32
        objects={"synthetic_initialized_g_pApp"};targets=set()
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=ce.fixture(image,va,raw,kind,seed,binding,tables)
            assert vals==fixtures[va,seed],(hex(va),seed,"fixture")
            assert json.loads(json.dumps(actual))==e,(hex(va),seed,"native evidence")
            assert e["bias"]+gs.GOT in e["reads"]
            for bind in e["bindings"]:
                assert bind["kind"]=="defined_plt"
                objects.add("defined_PLT:"+bind["symbol"])
            if kind:
                target=vals[10];targets.add(target)
                objects.add("exact_primary_vtable:"+table_by_target[target]["vtable_symbol"])
            else:assert vals[10]==0 and not e["virtual_sites"]
        assert targets==(set(table_by_target) if kind else set())
        result[a]=dict(model=r["model"],native_cases=32,game_state_local_closure=True,
                       conditional_global=True,conditional_objects=sorted(objects),
                       game_state_immutable=False,guarded_fp_semantic=True,
                       fp_domain="bounded binary32 FP arguments or finite start/duration; FPCR 0")
    return result
