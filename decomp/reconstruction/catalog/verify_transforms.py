"""Revalidate bounded transform evidence from original exact ELF words."""
import hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import transform_models as tm
from elf_image import Image
PINS={
 "matrix":(6,12,"ed018781b0e24fc2f1d4e61eb190a09b334888e246e4258a6f7bd4a2160973a6","826f2736763c8ad9bea5525dccc9a8fa3d1335776ffda0c17b0774e53bdc40da"),
 "normalize":(48,0,"4493d1995bb4e94b23c348082ef021740ebe07f18d8d4181bd2e3a27702b28a9","172406c0f701db0619ac73aecbe4bc56cfa8be04c92987056c7d0cdbe8053dd8"),
}
def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw
def verify(data,text,symbols,batch,kind,names,base,machine_rows):
    count,reject,e_sha,f_sha=PINS[kind]
    report=json.loads(pinned(batch/"transform-evidence.json",e_sha))
    assert report["elf_sha256"]==tm.lift.SHA and report["source_catalog_artifact"]==tm.CATALOG and report["domain"]==kind
    assert report["excluded_artifacts"]==[16494922046,16494853273,16495997427]
    assert report["native_cases"]==32*count and len(report["rejected"])==reject
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{32*count} independent native/compiled transform cases passed"
    image=Image(data);assert not image.textrel
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count and not evidence.keys()&{r["va"] for r in report["rejected"]}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]));result={};specs={}
    for va,r in evidence.items():
        a=va+base;size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==32
        assert {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        assert r["words"]==[f"{w:08x}" for w in words]
        s=tm.spec(names[a],kind);assert s is not None
        if s["copy"]:
            abi=r["spec"]["result_abi"]
            assert abi=="sret" or abi=="hfa" and s["kind"]==0 or abi=="packed_gpr" and s["kind"]!=0 and s["n"]*s["width"]<=128
            s=dict(s,result_abi=abi)
        assert s==r["spec"] and r["model"]=="TransformModel::"+s["family"] and len(r["case_evidence"])==32
        specs[va]=(s,words)
        tls=any(e["tls"] for e in r["case_evidence"])
        result[a]=dict(model=r["model"],native_cases=32,fp_domain="bounded exact intermediates; exceptional fallback excluded",bounded_intrinsic=True,guarded_fp_semantic=True,conditional_objects=["synthetic_TPIDR_EL0_guard_0x28"] if tls else [])
    lines=pinned(batch/"transform-fixtures.txt",f_sha).decode().splitlines()
    assert lines[0]=="gt403-transform-v1" and len(lines)==32*count+1
    seen=set();families={"transpose":0,"multiply":1,"determinant":2,"zero":3,"identity":4,"normalize":5}
    for line in lines[1:]:
        values=[int(x,16) for x in line.split()];va,seed=values[:2]
        assert va in specs and 0<=seed<32 and (va,seed) not in seen
        seen.add((va,seed));s,words=specs[va];e=evidence[va]["case_evidence"][seed]
        if kind=="normalize":
            a,want,_=tm.norm_inputs(s,seed);b=[]
        else:a,b,want=tm.matrix_inputs(s,seed)
        assert values==[va,seed,families[s["family"]],s["kind"],s["width"],s["n"],s.get("lanes",0),int(s["copy"]),len(a),len(b),len(want),*a,*b,*want,e["fpsr"]]
        assert e["fpsr"] in (0,16)
        trace=e["trace"]
        assert trace and trace[0]==0 and len(trace)<=4096 and all(0<=i<len(words) for i in trace) and words[trace[-1]]==0xd65f03c0
        assert not any(words[i]&0xfc000000==0x94000000 for i in trace)
        for i,j in zip(trace,trace[1:]):
            op=tm.lift.decode(words[i])
            if op and op[0]=="branch":assert j==i+op[3]
            elif op and op[0] in tm.lift.BRANCHES:assert j in (i+1,i+op[3])
            else:assert j==i+1
        assert e["tls"] in ([],list(range(0x28,0x30)))
        if e["tls"]:assert any(words[i]&0xffffffe0==0xd53bd040 for i in trace)
        assert len(e["immutable"])==len({va for va,_ in e["immutable"]})
        for at,v in e["immutable"]:assert image.immutable(at,1)==bytes([v])
        width=s["width"]//8;n=s["n"]
        if kind=="normalize":
            assert width*s["lanes"]<=e["read_bytes"]<=width*n and 0<=e["write_bytes"]<=width*n
            if s.get("result_abi") in ("hfa","packed_gpr"):assert e["write_bytes"]==0
            if s.get("result_abi")=="sret":assert e["write_bytes"]==width*n
        else:
            total=width*n*n
            assert 0<=e["write_bytes"]<=total
            if s["family"]=="multiply":assert e["read_bytes"]==2*total and e["write_bytes"]==total
            else:assert width*(n*n-n)<=e["read_bytes"]<=total
    assert len(seen)==32*count
    return result
