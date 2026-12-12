"""Pin and re-derive the concrete state slots and recursive erase dependency.
Replay all bounded tree cases with exact ordered free arguments and trace."""
import hashlib,json
import rift_tree_dispose as rt
from verify_game_clock_state import pinned
def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"rift-tree-dispose-evidence.json","8a8c8302dc6039354ef2965667b2eb4d3fc261bc83cd109ce4f1580eefe73499"))
    assert report["elf_sha256"]==rt.mc.lift.SHA and report["source_catalog_artifact"]==rt.CATALOG and report["inspection_artifact"]==rt.INSPECTION
    assert not report["rejected"] and report["native_cases"]==192
    assert pinned(batch/"compiled-native-result.txt","3ad63f119df2b6c26e2ded778996d9caaabc0712f732ec1a718196e66a9fb89a").decode().strip()=="3 independent rift-tree-dispose models, 192 conditional native/compiled comparisons"
    lines=pinned(batch/"rift-tree-dispose-fixtures.txt","aa89aca7beeb1439025fe6b882f667803a8238169ec934544561303bba5a9658").decode().splitlines()
    assert lines[0]=="gt403-rift-tree-dispose-v1" and len(lines)==193
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert va in rt.ROOTS and 0<=seed<64 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=rt.sd.setup(data);assert t==text and syms==symbols
    d,raws,rows=rt.derive(image,text,symbols,json.loads(pinned(inspection/"long-dispose-evidence.json",rt.INSPECT_SHA)))
    assert json.loads(json.dumps(d))==report["descriptor"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==3 and set(evidence)==set(rt.ROOTS)
    out={};total=0
    for va,r in evidence.items():
        a=va+base;name,kind=rt.ROOTS[va];raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["model"]=="RiftTreeDisposeModel::"+name and r["native_cases"]==64 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"] and r["words"]==rows[va]["words"]
        assert len(r["case_evidence"])==64
        count=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=rt.fixture(image,va,raw,kind,seed,d,raws)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            free=e["heap_import_events"];expected=e["result"][257:]
            assert e["result"][256]==len(expected)==len(free)
            assert [ev["argument"] for ev in free]==expected and len(set(expected))==len(expected)
            assert all(ev["symbol"]=="free" and ev["owner"]==rt.sd.DELETE and ev["site"]==rt.sd.DELETE and ev["plt"]==0x94dac0 and ev["response"] is None for ev in free)
            count+=len(free)
        assert count==(208 if kind==2 else 448)
        total+=count
        objects=["bounded_acyclic_disjoint_trees_up_to_three_nodes_each","right_subtree_node_left_subtree_order","optional_disjoint_vector_buffer","ordered_synthetic_free_arguments"]
        if kind!=2:objects.append("concrete_RiftWings_state_vtable_and_two_tree_fields")
        out[a]=dict(model=r["model"],native_cases=64,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"],conditional_rift_tree_dispose=True)
    assert len(out)==3 and total==1104
    return out
