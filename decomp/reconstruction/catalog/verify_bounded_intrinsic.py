"""Verify independent bounded original-body semantic fixtures and provenance."""
import hashlib,json,pathlib,sys,struct
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"semantic"))
import bounded_intrinsic as bi
PINS={
 "geometry":(48,"a90bd025e3bb7396a9d7a310195535a4775d86b6deb85f734acc09a13afb4761","0f2a00e30bc1f1f1e3eeade300efc7cf4d4abcc6f3da262ee7e9472bae12bfb8"),
 "bytes":(4,"b2272b9e15b763a5cafd8d9249552eefaa855f4302e7e10c79d382512f723ee0","aec6bd3a943e4763dc77483d69d1339b7f28bcce4140d8f5dbd22f92946215ca"),
}
def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw

def verify(data,text,symbols,batch,kind,names,base,machine_rows):
    count,evidence_sha,fixture_sha=PINS[kind]
    report=json.loads(pinned(batch/"intrinsic-evidence.json",evidence_sha))
    assert report["elf_sha256"]==bi.lift.SHA and report["source_catalog_artifact"]==bi.CATALOG and report["mode"]==kind
    assert report["excluded_artifacts"]==[16492773403,16494922046] and report["native_cases"]==count*64
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*64} independent native/compiled bounded intrinsic cases passed"
    expected_rejected=set() if kind=="geometry" else {0x176634c,0x17663dc}
    assert {r["va"] for r in report["rejected"]}==expected_rejected and len(report["rejected"])==len(expected_rejected)
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count and not expected_rejected&evidence.keys()
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    specs={};result={}
    for va,r in evidence.items():
        a=va+base;size=r["size"]
        assert names[a]==r["name"] and r["native_cases"]==64
        assert {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        assert r["words"]==[f"{w:08x}" for w in words]
        assert r["previous_machine"]==(a in machine_rows)==(kind=="bytes")
        if kind=="geometry":
            s=bi.geom_spec(names[a]);assert s is not None
        else:
            name,mode=bi.BYTE_TARGETS[va];assert names[a]==name
            s=dict(family=bi.NAMES[mode],mode=mode)
        assert s==r["spec"] and r["model"]=="BoundedIntrinsicModel::"+s["family"] and len(r["case_evidence"])==64
        specs[va]=(s,words)
        result[a]=dict(model=r["model"],native_cases=64,fp_domain="finite_small_exact_intermediates; native exceptional fallback excluded" if kind=="geometry" else "",bounded_intrinsic=True,guarded_fp_semantic=kind=="geometry")
    lines=pinned(batch/"intrinsic-fixtures.txt",fixture_sha).decode().splitlines()
    assert lines[0]==f"gt403-bounded-{kind}-v1" and len(lines)==count*64+1
    seen=set()
    for line in lines[1:]:
        w=line.split();va,seed=map(lambda x:int(x,16),w[:2])
        assert va in specs and 0<=seed<64 and (va,seed) not in seen
        seen.add((va,seed));s,words=specs[va];e=evidence[va]["case_evidence"][seed]
        if kind=="geometry":
            a,b,want=bi.geom_inputs(s,seed)
            values=[int(x,16) for x in w]
            assert values[:-1]==[va,seed,s["kind"],s["width"],s["count"],s["lanes"],int(s["family"]=="distance"),*a,*b,want] and values[-1] in (0,16)
            trace=e["trace"];assert trace and trace[0]==0 and all(0<=i<len(words) for i in trace) and words[trace[-1]]==0xd65f03c0
            assert not any(words[i]&0xfc000000==0x94000000 for i in trace)
            for i,j in zip(trace,trace[1:]):
                op=bi.lift.decode(words[i])
                if op and op[0]=="branch":assert j==i+op[3]
                elif op and op[0] in bi.lift.BRANCHES:assert j in (i+1,i+op[3])
                else:assert j==i+1
            unit=s["width"]//8*(2 if s["family"]=="distance" else 1)
            assert unit*s["lanes"]<=e["read_bytes"]<=unit*s["count"] and e["write_bytes"]==0
        else:
            mode=s["mode"];a,b,n,value,before,after,want,read,write=bi.byte_inputs(mode,seed)
            assert [int(x,16) for x in w[:8]]==[va,seed,mode,a,b,n,value,want] and w[8:]==[before.hex(),after.hex()]
            assert 0<e["trace_steps"]<=4096 and e["read_bytes"]==len(read) and e["write_bytes"]==len(write)
    assert len(seen)==count*64
    return result
