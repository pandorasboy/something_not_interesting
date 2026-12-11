"""Promote exact local matrix closure cases and native storage variants."""
import hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import matrix_closure as mc
import direct_forwarding as df
from elf_image import Image

def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw
def verify(data,text,symbols,batch,names,base,machine_rows):
    report=json.loads(pinned(batch/"matrix-closure-evidence.json","dc6f745f177a5794ca7c876e082154f069d85265ce301bcde527afa567569a8e"))
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==mc.CATALOG and report["domain"]=="matrix"
    assert report["excluded_artifacts"]==[16496586277,16495599171] and report["native_cases"]==96
    assert (batch/"compiled-native-result.txt").read_text().strip()=="96 independent native/compiled matrix closure cases passed"
    evidence={r["va"]:r for r in report["models"]}
    assert len(report["models"])==len(evidence)==3 and set(evidence)=={0x9f75a0,0x9fa864,0x9ff1bc}
    assert len(report["rejected"])==15 and not evidence.keys()&{r["va"] for r in report["rejected"]}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]));image=Image(data)
    stubs=df.exact_stubs(image,symbols);assert not image.textrel
    def exact(va,size):
        assert {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];return data[off:off+size]
    def words(raw):return [w for w, in struct.iter_unpack("<I",raw)]
    result={};specs={}
    for va,r in evidence.items():
        a=va+base
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==32
        raw=exact(va,r["size"])
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"] and r["words"]==[f"{w:08x}" for w in words(raw)]
        s=mc.spec(names[a],"matrix")
        assert s==r["spec"] and r["model"]=="MatrixClosureModel::"+s["family"]
        assert len(r["case_evidence"])==32
        specs[va]=(s,raw)
        objects=["synthetic_TPIDR_EL0_guard_0x28"]
        if va==0x9ff1bc:objects.append("defined_PLT:_ZNK7CL_Mat3IdE3detEv")
        result[a]=dict(model=r["model"],native_cases=32,fp_domain="bounded exact matrix intermediates",bounded_intrinsic=True,guarded_fp_semantic=True,conditional_objects=objects,matrix_local_closure=va==0x9ff1bc)
    lines=pinned(batch/"matrix-closure-fixtures.txt","f83c7e770736f12ae45dbb152041e2a24bff9340e0ff40bca3744bf387fd8a1d").decode().splitlines()
    assert lines[0]=="gt403-matrix-closure-v1" and len(lines)==97
    seen=set()
    for line in lines[1:]:
        v=[int(x,16) for x in line.split()];va,seed=v[:2]
        assert va in specs and 0<=seed<32 and (va,seed) not in seen;seen.add((va,seed))
        s,raw=specs[va];e=evidence[va]["case_evidence"][seed]
        a,b,want=mc.matrix_inputs(s,seed)
        op=6 if s["family"]=="transpose_native_last" else 2
        assert v==[va,seed,op,s["kind"],s["width"],4,0,0,len(a),len(b),len(want),*a,*b,*want,e["fpsr"]]
        assert e["fpsr"] in (0,16) and e["tls"]==list(range(0x28,0x30))
        bindings={r["branch_va"]:r for r in e["bindings"]}
        assert len(bindings)==len(e["bindings"])
        bodies={va:raw}
        for c in e["closure"]:
            start,size=c["va"],c["size"];assert start not in bodies
            if start in bindings:
                bind=bindings[start]
                assert stubs[start]==bind and bind["kind"]=="defined_plt"
                blob=b"".join(int(w,16).to_bytes(4,"little") for w in bind["words"])
            else:blob=exact(start,size)
            assert len(blob)==size and hashlib.sha256(blob).hexdigest()==c["sha256"] and c["words"]==[f"{w:08x}" for w in words(blob)]
            assert not any(start<t+len(b) and t<start+size for t,b in bodies.items())
            bodies[start]=blob
        if op==6:
            assert len(bodies)==1 and not bindings and not e["slot_read"]
        else:
            assert set(bodies)=={va,0x97fb10,0x9f4350} and set(bindings)=={0x97fb10}
            r=bindings[0x97fb10];assert r["target_va"]==0x9f4350
            assert e["slot_read"]==list(range(r["slot_va"],r["slot_va"]+8))
        assert len(e["immutable"])==len({at for at,_ in e["immutable"]})
        for at,val in e["immutable"]:assert image.immutable(at,1)==bytes([val])
        trace=e["trace"];assert trace and trace[0]==va and len(trace)<=16384
        code={start+4*i:(start,w) for start,blob in bodies.items() for i,w in enumerate(words(blob))}
        assert set(trace)<=code.keys() and bodies.keys()<=set(trace)
        bias=0x40000000+((seed&1)<<32);links=[mc.STOP]
        for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
            start,w=code[pc]
            if w&0x7c000000==0x14000000:
                assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
                if w&0x80000000:links.append(pc+bias+4)
            elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
            elif w&0xfffffc1f==0xd61f0000:
                assert start in bindings and pc==start+12 and nxt==bindings[start]["target_va"]
            else:
                op0=mc.lift.decode(w)
                if op0 and op0[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op0[3])
                else:assert nxt==pc+4
        assert not links
        assert e["read_bytes"]==s["width"]//8*16
        assert e["write_bytes"]==(64 if op==6 else 0)
    assert len(seen)==96
    return result
