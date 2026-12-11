"""Verify exact conditional forwarding evidence, independently of model execution."""
import hashlib,json,pathlib,sys,struct
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import forwarding_contract as fw
import direct_forwarding as df
from elf_image import Image
PINS={
    "forwarding":(89,"0d8a99bf18cb9b82aee11e6f5fd64f8c1bce16aaf55ec29dd83a62ab0c43410f","ce97939e9bd6b1149faec35a7ae7c18b300090f71f345f2b145048e0c26e2a3b","forwarding boundary"),
    "direct-forwarding":(1251,"22684c3b20c3ab2c876423f43c88d643566016f2eda4ecea5ddb7516c395c0e4","5935e08564eb721e7d9ce1ef0e0c6ee098c33cb8a47a7c5693c852ac1ee0aeb3","direct forwarding"),
}
def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest;return raw

def evaluate(p,args,mem,reads):
    base,offsets,delta=p
    if base==-1:assert not offsets;return delta&fw.MASK
    value=args[base]
    for off in offsets:
        assert value and value+off<=fw.MASK
        reads.add(value+off);value=mem[value+off]
    return (value+delta)&fw.MASK

def verify(data,text,symbols,batch,kind,names,base,machine_rows):
    if kind=='framed-delegation':return verify_framed(data,text,symbols,batch,names,base,machine_rows)
    if kind=='ordered-delegation':return verify_ordered(data,text,symbols,batch,names,base,machine_rows)
    count,fixture_sha,evidence_sha,label=PINS[kind]
    direct=kind=="direct-forwarding"
    report=json.loads(pinned(batch/(kind+"-evidence.json"),evidence_sha))
    assert report["elf_sha256"]==fw.lift.SHA and report["source_catalog_artifact"]==fw.CATALOG
    assert report["native_cases"]==count*8 and not report["rejected"]
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*8} independent native/compiled {label} cases passed"
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count
    image=Image(data)
    if direct:
        stubs=df.exact_stubs(image,symbols);assert len(stubs)==report["exact_stubs"]
    specs={};results={}
    for va,r in evidence.items():
        a=va+base
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==8
        assert {size for size,_ in symbols[va]}=={r["size"]}
        assert text[3]<=va<va+r["size"]<=text[3]+text[5]
        assert not any(va<t<va+r["size"] for t in symbols if va<t<va+r["size"])
        off=text[4]+va-text[3];raw=data[off:off+r["size"]]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        assert r["words"]==[f"{w:08x}" for w in words]
        spec=df.classify(words) if direct else fw.classify(words)
        assert spec is not None and json.loads(json.dumps(spec))==r["spec"]
        if direct:
            binding=df.binding(va,words,symbols,stubs)
            assert binding is not None and binding==r["binding"]
            assert r["model"]==df.PREFIX+binding["kind"]
            callbacks=[binding["symbol"]] if "symbol" in binding else binding["aliases"]
        else:
            binding=None
            assert r["model"]==fw.PREFIX+spec["family"]
            callbacks=["synthetic_indirect_tail_callback"]
        specs[va]=(spec,binding)
        results[a]=dict(model=r["model"],native_cases=8,fp_domain="",callbacks=callbacks,conditional_boundary=True)
    lines=pinned(batch/(kind+"-fixtures.txt"),fixture_sha).decode().splitlines()
    assert lines[0]==f"gt403-{kind}-v1"
    rows=iter(lines[1:])
    def take(n=None):
        v=[int(x,16) for x in next(rows).split()]
        if n is not None:assert len(v)==n
        return v
    def expr(p):
        want=[fw.MASK,0,0] if p is None else [p[0]&fw.MASK,len(p[1]),p[2]&fw.MASK,*p[1]]
        assert take()==want
    seen=set()
    for _ in range(count):
        head=take(4 if direct else 2);va=head[0]
        assert va in specs and va not in seen;seen.add(va)
        spec,binding=specs[va]
        if direct:
            mode={"defined_text":0,"defined_plt":1,"import_plt":2}[binding["kind"]]
            assert head==[va,mode,binding["target_va"],binding["slot_va"]]
            for p in spec["outputs"]:expr(p)
        else:
            assert head==[va,len(spec["paths"])]
            for p in spec["paths"]:
                assert take(2)==[int(p["target"] is not None),int(bool(p["nonzero"]))]
                expr(p["guard"]);expr(p["target"])
                for e in p["outputs"]:expr(e)
        for seed in range(8):
            if direct:
                s,bias,callback,response,result,n=take(6)
                assert bias==0x40000000+((seed&1)<<32)
                assert callback==(0x30000+(seed//2)*0x1000 if mode==2 else bias+binding["target_va"])
                args,mem,want_response=df.seeds(spec,seed)
                path=spec;dispatched=1;target=callback
            else:
                s,callback,response,dispatched,target,result,n=take(7)
                path,args,mem,want_callback,want_response=fw.seed_fixture(spec,seed)
                assert callback==want_callback
                assert dispatched==int(path["target"] is not None)
                assert evidence[va]["case_trace"][seed]==path["path"]
            assert s==seed and response==want_response and n==len(mem)
            assert take(29)==args
            assert [take(2) for _ in range(n)]==[list(p) for p in sorted(mem.items())]
            reads=set()
            if not direct and path["guard"] is not None:
                assert bool(evaluate(path["guard"],args,mem,reads))==path["nonzero"]
            outputs=[evaluate(p,args,mem,reads) for p in path["outputs"]]
            if direct and mode:outputs[16:18]=[bias+binding["slot_va"],callback]
            if not direct:
                want_target=evaluate(path["target"],args,mem,reads) if dispatched else 0
                assert target==want_target==(callback if dispatched else 0)
            assert take(29)==outputs and reads==set(mem)
            assert result==(response if dispatched else outputs[0])
    assert seen==set(evidence)
    assert take(4 if direct else 2)==[0]*(4 if direct else 2)
    assert next(rows,None) is None
    return results

def verify_framed(data,text,symbols,batch,names,base,machine_rows):
    import framed_delegation as fd
    count=2124
    report=json.loads(pinned(batch/"framed-delegation-evidence.json","01334c55e161b3f7ded43c593b9b30b320a5ac352429be3552f6c193fd18a372"))
    assert report["elf_sha256"]==fw.lift.SHA and report["source_catalog_artifact"]==fw.CATALOG
    assert report["native_cases"]==count*8 and not report["rejected"]
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*8} independent native/compiled framed delegation cases passed"
    stubs=df.exact_stubs(Image(data),symbols)
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    specs={};result={}
    for va,r in evidence.items():
        a=va+base;size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==8
        assert {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        assert r["words"]==[f"{w:08x}" for w in words]
        spec=fd.classify(words)
        assert spec is not None and json.loads(json.dumps(spec))==r["spec"]
        binding=fd.binding(va,words,spec,symbols,stubs)
        assert binding==r["binding"] and r["model"]=="FramedDelegationModel::"+binding["kind"]
        specs[va]=(spec,binding)
        result[a]=dict(model=r["model"],native_cases=8,fp_domain="",conditional_boundary=True,callbacks=[binding["symbol"]] if "symbol" in binding else binding["aliases"])
    lines=pinned(batch/"framed-delegation-fixtures.txt","998f6efcf65a6e67b38c3dd4fa679909d00eab5c7770a34fc8c0decdf18b0944").decode().splitlines()
    assert lines[0]=="gt403-framed-delegation-v1"
    rows=iter(lines[1:]);seen=set()
    def take(n=None):
        values=[int(x,16) for x in next(rows).split()]
        if n is not None:assert len(values)==n
        return values
    for _ in range(count):
        va,mode,target,slot=take(4)
        assert va in specs and va not in seen;seen.add(va)
        spec,r=specs[va]
        assert mode=={"defined_text":0,"defined_plt":1,"import_plt":2}[r["kind"]] and (target,slot)==(r["target_va"],r["slot_va"])
        for b,s,d in spec["before"]+spec["after"]:assert take()==[b&fw.MASK,len(s),d&fw.MASK,*s]
        for seed in range(8):
            s,bias,callback,n=take(4)
            assert s==seed and bias==0x40000000+((seed&1)<<32)
            assert callback==(0x30000+(seed//2)*0x1000 if mode==2 else bias+target)
            args,mem,changed=fd.seeds(spec,seed)
            assert n==len(mem) and take(31)==args and take(19)==changed
            assert [take(2) for _ in range(n)]==[list(p) for p in sorted(mem.items())]
            root=bias+va
            before=[fd.evaluate(p,args,mem,[0]*19,root) for p in spec["before"]]
            if mode:before[16:18]=[bias+slot,callback]
            after=[fd.evaluate(p,args,mem,changed,root) for p in spec["after"]]
            assert take(31)==before and take(31)==after
            assert after[19:]==args[19:]
    assert seen==set(evidence) and take(4)==[0]*4 and next(rows,None) is None
    return result

def verify_ordered(data,text,symbols,batch,names,base,machine_rows):
    import ordered_delegation as od
    count=2596
    report=json.loads(pinned(batch/"ordered-delegation-evidence.json","985f442342d8748de826377e4c5cd72cda8cc80b98aaa4df2c6f434c6f23e6c8"))
    assert report["elf_sha256"]==fw.lift.SHA and report["source_catalog_artifact"]==od.CATALOG
    assert report["native_cases"]==count*8 and not report["rejected"]
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*8} independent native/compiled ordered delegation cases passed"
    stubs=df.exact_stubs(Image(data),symbols)
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    specs={};result={}
    for va,r in evidence.items():
        a=va+base;size=r["size"]
        assert a not in machine_rows and names[a]==r["name"] and r["native_cases"]==8
        assert {n for n,_ in symbols[va]}=={size}
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        assert r["words"]==[f"{w:08x}" for w in words]
        spec=od.classify(words)
        assert spec is not None and json.loads(json.dumps(spec))==r["spec"]
        bindings=od.bindings(va,words,spec,symbols,stubs)
        assert bindings==r["bindings"] and r["model"]=="OrderedDelegationModel::calls_"+str(len(bindings))
        specs[va]=(spec,bindings)
        callbacks=[name for binding in bindings for name in ([binding["symbol"]] if "symbol" in binding else binding["aliases"])]
        result[a]=dict(model=r["model"],native_cases=8,fp_domain="",conditional_boundary=True,callbacks=callbacks)
    lines=pinned(batch/"ordered-delegation-fixtures.txt","56b23bde8b6932833ea6d39d9b66b5267bbd793ed42e441f3bf1f1fdb29f47a9").decode().splitlines()
    assert lines[0]=="gt403-ordered-delegation-v1"
    rows=iter(lines[1:]);seen=set()
    def take(n=None):
        values=[int(x,16) for x in next(rows).split()]
        if n is not None:assert len(values)==n
        return values
    def expr(p):
        b,s,d=p
        return [b&fw.MASK,len(s),d&fw.MASK,*s]
    for _ in range(count):
        va,n,frame=take(3)
        assert va in specs and va not in seen;seen.add(va)
        spec,bindings=specs[va]
        assert n==len(bindings) and frame==len(spec["stack_writes"])
        for j,r in enumerate(bindings):
            assert take(3)==[{"defined_text":0,"defined_plt":1,"import_plt":2}[r["kind"]],r["target_va"],r["slot_va"]]
            for p in spec["boundaries"][j]:assert take()==expr(p)
        for p in spec["after"]:assert take()==expr(p)
        for off,p in spec["stack_writes"]:assert take()==[off&fw.MASK,*expr(p)]
        for seed in range(8):
            s,bias,nmem=take(3)
            assert s==seed and bias==0x40000000+((seed&1)<<32)
            args,mem,changed=od.seeds(spec,seed)
            assert nmem==len(mem) and take(31)==args and take(19*n)==changed
            imports={slot:0x30000+(seed//2)*0x4000+j*0x1000 for j,slot in enumerate(sorted({r["slot_va"] for r in bindings if r["kind"]=="import_plt"}))}
            callbacks=[imports[r["slot_va"]] if r["kind"]=="import_plt" else bias+r["target_va"] for r in bindings]
            assert take(n)==callbacks
            assert [take(2) for _ in range(nmem)]==[list(p) for p in sorted(mem.items())]
            root=bias+va
            for j,r in enumerate(bindings):
                before=[od.evaluate(p,args,mem,changed[:19*j],root) for p in spec["boundaries"][j]]
                if r["kind"]!="defined_text":before[16:18]=[bias+r["slot_va"],callbacks[j]]
                assert take(31)==before and before[30]==root+4*(spec["sites"][j]+1)
            after=[od.evaluate(p,args,mem,changed,root) for p in spec["after"]]
            assert take(31)==after and after[19:]==args[19:]
            assert take(frame)==[od.evaluate(p,args,mem,changed,root) for _,p in spec["stack_writes"]]
    assert seen==set(evidence) and take(3)==[0]*3 and next(rows,None) is None
    return result
