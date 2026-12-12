"""Re-derive exact SmartPtr assignments and all original atomic dependency
bindings; replay the pinned differential fixture for every root."""
import hashlib,json
import smartptr_assignment_families as sa
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"smartptr-assignment-families-evidence.json","69f7868ef082b9b3678ec60ad82cf42ffabc88d34405bc7843746186c2a1ad7a"))
    assert report["elf_sha256"]==sa.mc.lift.SHA and report["source_catalog_artifact"]==sa.CATALOG and report["inspection_artifact"]==sa.INSPECTION
    assert not report["rejected"] and report["native_cases"]==1072
    assert pinned(batch/"compiled-native-result.txt","00327ed03b52a7dd8992f469c1ac740742d27cc376307a190ea3632aab162f1f").decode().strip()=="67 independent smartptr-assignment-families models, 1072 conditional native/compiled comparisons"
    lines=pinned(batch/"smartptr-assignment-families-fixtures.txt","614633303c044ee4b4763aca7e65ae3a41472058621a1badc4b6f269fe371bc7").decode().splitlines()
    assert lines[0]=="gt403-smartptr-assignment-families-v1" and len(lines)==1073
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert 0<=seed<16 and (va,seed) not in fixtures;fixtures[va,seed]=vals
    image,t,syms=sa.sd.setup(data);assert t==text and syms==symbols
    descriptors,raws,rows=sa.derive(image,text,symbols,json.loads(pinned(inspection/"scale-family-evidence.json",sa.INSPECT_SHA)))
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==len(descriptors)==67 and set(evidence)==set(descriptors)
    assert set(fixtures)=={(va,seed) for va in descriptors for seed in range(16)}
    out={};total_inc=0;total_dec=0;total_equal=0
    for va,r in evidence.items():
        d=descriptors[va];a=va+base;raw=raws[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"]==rows[va]["name"]
        assert r["native_cases"]==16 and r["size"]==120==len(raw) and r["body_sha256"]==hashlib.sha256(raw).hexdigest()==rows[va]["body_sha256"]
        assert json.loads(json.dumps(d))==r["descriptor"] and r["model"]=="SmartPtrAssignmentFamiliesModel::Assign"
        assert d["copy_skeleton"]=="814cd599f138a057f0a9e0d9632b0172742d2c753ad6535008878b21a54aaed7"
        assert d["cas_size"]==60 and d["cas_sha256"]=="78f974c820cef3084ad831521bf53231565b6c95b567e50b84aaf846b2c7f0cf"
        assert len(r["case_evidence"])==16
        observed=set();inc=dec=equal=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=sa.fixture(image,va,raw,d,seed,raws)
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            assert e["seed"]==seed and e["fpsr"]==0 and not e["tls"] and not e["immutable"]
            observed.add((e["bias"],e["old"],e["new"]))
            inc+=e["old"]!=e["new"] and bool(e["new"])
            dec+=e["old"]!=e["new"] and bool(e["old"])
            equal+=e["old"]==e["new"]
            assert sa.bf.DECREF+60 not in e["trace"]
        A,B=sa.CTRL
        assert observed=={(bias,old,new) for bias in (0x40000000,0x140000000) for old,new in ((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))}
        assert (inc,dec,equal)==(8,8,4)
        total_inc+=inc;total_dec+=dec;total_equal+=equal
        out[a]=dict(model=r["model"],native_cases=16,game_state_local_closure=False,conditional_global=False,conditional_objects=sorted(["initialized_disjoint_SmartPtr_source_and_destination","equal_pointer_noop","positive_source_reference_increment","uncontended_original_atomic_exchange","nonterminal_previous_owner_release"]),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",callbacks=[],conditional_smartptr_assignment_families=True)
    assert len(out)==67 and (total_inc,total_dec,total_equal)==(536,536,268)
    return out
