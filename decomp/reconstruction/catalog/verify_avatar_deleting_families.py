"""Independently rederive concrete avatar D0 slots, zero-offset RTTI paths
and the exact shared destructor/tree closure; replay every pinned native case."""
import collections,hashlib,json
import avatar_deleting_families as af
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"avatar-deleting-families-evidence.json","d36091da30dc0276b9a0f1358326566964d422f731c8f9c2f1e2d9e9fe5d2579"))
    assert report["elf_sha256"]==af.mc.lift.SHA and report["source_catalog_artifact"]==af.CATALOG and report["inspection_artifact"]==af.INSPECTION
    assert not report["rejected"] and not report["structural_rejections"] and report["native_cases"]==4848
    assert pinned(batch/"compiled-native-result.txt","5aadcb3602f3ae4d286d590aaa6a05957f5023241b524998a9fba6490c02a183").decode().strip()=="303 independent avatar-deleting-families models, 4848 conditional native/compiled comparisons"
    lines=pinned(batch/"avatar-deleting-families-fixtures.txt","f5f2f031873de841626be3927b53bbceb6691ecdc874e6a4cdca706ff5265ed0").decode().splitlines()
    assert lines[0]=="gt403-avatar-deleting-families-v1" and len(lines)==4849
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<16 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=af.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows,common,excluded=af.derive(image,text,symbols,json.loads(pinned(inspection/"scale-family-evidence.json",af.INSPECT_SHA)))
    assert not excluded and json.loads(json.dumps(common))==report["common"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==303 and set(evidence)==set(descriptors)
    assert collections.Counter(d["kind"] for d in descriptors.values())=={0:1,1:1,2:1,3:20,4:280}
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(16)}
    out={};free_count=collections.Counter()
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va];kind=d["kind"]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==16 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="AvatarDeletingFamiliesModel::"+("EraseTree","DestroyAvatar","DestroyGeneric","DeleteAvatar","DeleteGeneric")[kind]
        assert len(r["case_evidence"])==16
        shapes=set();masks=set();nfree=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=af.fixture(image,va,raw,d,seed,raws,common)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["kind"]==kind and e["fpsr"]==0 and not e["immutable"] and not e["tls"] and common["unwind_site"] not in e["trace"]
            shapes.add((e["bias"],e["shape"]));masks.add((e["bias"],e["mask"]))
            events=e["heap_import_events"];expected=e["result"][257:]
            assert e["result"][256]==len(expected)==len(events) and len(set(expected))==len(expected)
            assert [ev["argument"] for ev in events]==expected
            assert all(ev["symbol"]=="free" and ev["owner"]==af.sd.DELETE and ev["site"]==af.sd.DELETE and ev["plt"]==0x94dac0 and ev["response"] is None for ev in events)
            if kind>=3:assert expected[-1]==vals[3] and events[-1]["return_site"]==af.mc.STOP-e["bias"]
            else:assert vals[3] not in expected
            nfree+=len(events)
        assert shapes=={(bias,shape) for bias in (0x40000000,0x140000000) for shape in range(8)}
        assert masks=={(bias,mask) for bias in (0x40000000,0x140000000) for mask in (range(4) if kind in (2,4) else (0,))}
        assert nfree==(34,34,50,50,66)[kind];free_count[kind]+=nfree
        objects=["bounded_disjoint_acyclic_tree_up_to_three_nodes","ordered_synthetic_free_arguments","no_post_free_access"]
        if kind:objects+=["exact_original_base_vtable_restoration",d["owner"]]
        if kind in (2,4):objects.append("two_optional_disjoint_owned_pointers")
        if kind>=3:objects+=["exact_concrete_primary_D0_slot","unique_zero_offset_RTTI_path","receiver_free_after_original_base_closure"]
        out[a]=dict(model=r["model"],native_cases=16,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"],conditional_avatar_deleting_families=True)
    assert len(out)==303 and free_count=={0:34,1:34,2:50,3:1000,4:18480} and sum(free_count.values())==19598
    return out
