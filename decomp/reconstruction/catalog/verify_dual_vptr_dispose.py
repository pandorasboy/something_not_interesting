"""Re-derive every multi-state disposal descriptor from the original ELF
and pinned longer-dispose inspection. Replay every original case and verify
ordered synthetic free arguments and all null/non-null masks at both biases."""
import hashlib,json
import dual_vptr_dispose as ms
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"dual-vptr-dispose-evidence.json","d800dc6713c01c06b46490ea576a79ba7385c8945a963b55491da4beb9c8b137"))
    assert report["elf_sha256"]==ms.mc.lift.SHA and report["source_catalog_artifact"]==ms.CATALOG and report["inspection_artifact"]==ms.INSPECTION
    assert not report["rejected"] and report["native_cases"]==256
    assert pinned(batch/"compiled-native-result.txt","ce1ad4571f4bf99eb681e35f6dc53bcd178d383f2cb87a7a531a3870c846aaca").decode().strip()=="4 independent dual-vptr-dispose models, 256 conditional native/compiled comparisons"
    lines=pinned(batch/"dual-vptr-dispose-fixtures.txt","25f024bc1d9cd679da4b7cfbc67973edb9c11bff62f5bf6a0d3cdf73ddbb3202").decode().splitlines()
    assert lines[0]=="gt403-dual-vptr-dispose-v1" and len(lines)==257
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<64 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=ms.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows=ms.derive(image,text,symbols,json.loads(pinned(inspection/"long-dispose-evidence.json",ms.INSPECT_SHA)))
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==4 and set(evidence)==set(descriptors)
    assert [sum(d["kind"]==i for d in descriptors.values()) for i in range(3)]==[2,2,0]
    out={};total_free=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;kind=d["kind"];n=len(d["fields"]);raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==64 and r["size"]==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"] and r["words"]==rows[va]["words"]
        assert json.loads(json.dumps(d))==r["descriptor"]
        assert r["model"]=="DualVptrDisposeModel::"+("DestroyState_" if kind==0 else "DisposeEmbedded_" if kind==1 else "InlineDispose_")+f"{va:x}"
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
        objects=["exact_primary_secondary_vtable_headers_rtti_offset_to_top","single_original_SIMD_16_byte_store","initialized_disjoint_owned_pointer_storage","all_null_nonnull_masks_at_two_biases","ordered_synthetic_free_arguments"]
        objects.append(("standalone_state:" if kind==0 else "embedded_primary_slot:" if kind==1 else "inline_control_block_dispose:")+d["owner"])
        out[a]=dict(model=r["model"],native_cases=64,game_state_local_closure=False,conditional_global=False,
            conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:free","defined_PLT:_ZdlPv"],conditional_dual_vptr_dispose=True)
    assert len(out)==4 and total_free==256
    return out
