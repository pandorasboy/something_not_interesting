"""Re-derive every multi-state disposal descriptor from the original ELF
and pinned longer-dispose inspection. Replay every original case and verify
ordered synthetic free arguments and all null/non-null masks at both biases."""
import hashlib,json
import multi_state_dispose as ms
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"multi-state-dispose-evidence.json","2b6043b99c7b9574965d68ab72a1d583814063514599f950c75ab4aa303968b0"))
    assert report["elf_sha256"]==ms.mc.lift.SHA and report["source_catalog_artifact"]==ms.CATALOG and report["inspection_artifact"]==ms.INSPECTION
    assert not report["rejected"] and report["native_cases"]==1856
    assert pinned(batch/"compiled-native-result.txt","b078804d5171646fcbad2e57da4cc7f9a74499f30547e196b061245def9e07d6").decode().strip()=="29 independent multi-state-dispose models, 1856 conditional native/compiled comparisons"
    lines=pinned(batch/"multi-state-dispose-fixtures.txt","291da296094e8d16f1676fa9c430acdaf2985b687ccd9c3b1f503524e0adeb61").decode().splitlines()
    assert lines[0]=="gt403-multi-state-dispose-v1" and len(lines)==1857
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<64 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=ms.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows=ms.derive(image,text,symbols,json.loads(pinned(inspection/"long-dispose-evidence.json",ms.INSPECT_SHA)))
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==29 and set(evidence)==set(descriptors)
    assert [sum(d["kind"]==i for d in descriptors.values()) for i in range(3)]==[10,10,9]
    out={};total_free=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;kind=d["kind"];n=len(d["fields"]);raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==64 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"] and r["words"]==rows[va]["words"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="MultiStateDisposeModel::"+("DestroyState_" if kind==0 else "DisposeEmbedded_" if kind==1 else "InlineDispose_")+f"{va:x}"
        assert len(r["case_evidence"])==64
        masks=set();count=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=ms.fixture(image,va,raw,d,seed,raws[d["body"]])
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            masks.add((e["bias"],e["mask"]))
            free=e["heap_import_events"];expected=e["result"][257:]
            assert e["result"][256]==len(expected)==len(free)==e["mask"].bit_count()
            assert [ev["argument"] for ev in free]==expected
            assert all(ev["symbol"]=="free" and ev["owner"]==ms.sd.DELETE and ev["site"]==ms.sd.DELETE and ev["plt"]==0x94dac0 and ev["response"] is None for ev in free)
            assert len(e["reads"])==8*(n+int(kind==1)) and len(e["writes"])==8*len(d["stores"])
            count+=len(free)
        assert masks=={(bias,mask) for bias in (0x40000000,0x140000000) for mask in range(1<<n)}
        assert count==32*n;total_free+=count
        objects=["exact_relocation_backed_vtable_address_points","initialized_disjoint_owned_pointer_storage","all_null_nonnull_masks_at_two_biases","ordered_synthetic_free_arguments"]
        objects.append(("standalone_state:" if kind==0 else "embedded_primary_slot:" if kind==1 else "inline_control_block_dispose:")+d["owner"])
        out[a]=dict(model=r["model"],native_cases=64,game_state_local_closure=False,conditional_global=False,
            conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"],conditional_multi_state_dispose=True)
    assert len(out)==29 and total_free==2592
    return out
