"""Pin original concrete receiver/slot inspection, re-derive all exact
bodies and replay all eight bounded file-read models. No real file I/O."""
import hashlib,json
import file_read as fr
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch,inspection,names,base,machine_rows,existing):
    report=json.loads(pinned(batch/"file-read-evidence.json","b82c0805f121e75a766df388a480dca3093cdfd27d7945441a959085c547a07f"))
    assert report["elf_sha256"]==fr.mc.lift.SHA and report["source_catalog_artifact"]==fr.CATALOG and report["inspection_artifact"]==fr.INSPECTION
    assert not report["rejected"] and report["native_cases"]==256
    assert pinned(batch/"compiled-native-result.txt","182e4fd1ff4984b968547e785f8273e8811aff35ba7f4d3f4e72a969d4d6c4bf").decode().strip()=="8 independent file-read models, 256 conditional native/compiled comparisons"
    lines=pinned(batch/"file-read-fixtures.txt","d9b5b73e8deb8ea92dea2e120735a4a2bbaf8b6c83139ae33221716ef78f35e8").decode().splitlines()
    assert lines[0]=="gt403-file-read-v1" and len(lines)==257
    fixtures={}
    for line in lines[1:]:
        vals=[int(x,16) for x in line.split()];va,seed=vals[:2]
        assert va in fr.ROOTS and 0<=seed<32 and (va,seed) not in fixtures
        fixtures[va,seed]=vals
    image,t,syms=fr.setup(data);assert t==text and syms==symbols
    binding,rows,raws=fr.derive(image,text,symbols,json.loads(pinned(inspection/"short-dispatch-evidence.json",fr.INSPECT_SHA)))
    assert binding==report["receiver_binding"]
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==8 and set(evidence)==set(fr.ROOTS)
    result={};total=0
    for va,r in evidence.items():
        a=va+base;name,width=fr.ROOTS[va]
        assert a not in machine_rows and a not in existing and names[a]==r["name"] and r["native_cases"]==32
        assert all(r[k]==v for k,v in rows[va].items()) and r["model"]=="FileReadModel::"+name
        assert len(r["case_evidence"])==32
        count=0
        for seed,e in enumerate(r["case_evidence"]):
            vals,actual=fr.fixture(image,va,raws[va],width,seed,binding,raws[fr.READ])
            assert vals==fixtures[va,seed] and json.loads(json.dumps(actual))==e,(hex(va),seed)
            _,_,_,n,handle,delivered,*_=vals
            events=e["file_import_events"]
            assert len(events)==int(bool(handle)) and e["fpsr"]==0 and not e["immutable"] and not e["tls"]
            assert e["reads"]==sorted(fr.gs.span(fr.FILE+8,8)|(fr.gs.span(fr.FILE,8) if width else set()))
            assert e["writes"]==list(range(fr.DEST,fr.DEST+delivered))
            assert all(ev["symbol"]=="fread" and ev["owner"]==fr.READ and ev["site"]==fr.READ+24 and ev["plt"]==fr.PLT and ev["argument"]==fr.DEST and ev["length"]==n and ev["count"]==1 and ev["handle"]==handle and ev["memory_size"]==delivered and ev["delivered"]==vals[6:6+delivered] and ev["response"]==int(delivered==n) for ev in events)
            assert e["result"][0]==int(bool(width) or bool(handle and delivered==n))
            count+=len(events)
        assert count==24
        total+=count
        objects=["initialized_concrete_File_Default","bounded_explicit_fread_delivery_1_to_16_byte_request","null_handle_no_import"]
        if width:objects.append("exact_primary_virtual_slot_0x28_and_unconditional_true_return")
        result[a]=dict(model=r["model"],native_cases=32,game_state_local_closure=False,conditional_global=False,
            conditional_objects=sorted(objects),game_state_immutable=False,guarded_fp_semantic=False,fp_domain="",
            callbacks=["synthetic_import:fread"],conditional_file_read=True)
    assert total==192
    return result
