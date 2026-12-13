#!/usr/bin/env python3
"""Numeric-key RB-tree find family: exact original bounded search closure.
Signed int, unsigned int and unsigned long comparator bodies only.
Initialized valid finite tree shapes, no allocation, lifetime or mutation.
Nonprimitive comparisons and unwind remain outside the verified domain.
"""
import argparse,collections,hashlib,json,pathlib,struct,traceback
import iterator_copy_bulk as ib
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc,span,put
GROUP="28cc575748b67a6a57b59dac7fd74fce6f38b2c58e9b782aa25d1bae742645f7"
COMPS={0x1402ad0:(4,True,"_ZNKSt4lessIiEclERKiS2_"),0x1560dfc:(4,False,"_ZNKSt4lessIjEclERKjS2_"),0x15bc308:(8,False,"_ZNKSt4lessImEclERKmS2_")}
OBJ=0x800100
KEY=0xa00100
NODE=0xc00100
CASES=32
def digest(b):return hashlib.sha256(b).hexdigest()
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def derive(data,rank,current):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    g=p.groups[GROUP];assert len(g["members"])==52
    raw={};models={};rows={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        return dict(va=v,size=size,body_sha256=digest(b),words=words(b),aliases=sorted(a for _,a in symbols[v]))
    def external(v):
        b=raw[v];edges={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            assert w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(b):continue
            rec=mc.STUBS.get(t)
            assert rec and rec["kind"]=="defined_plt" and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"];raw[t]=stub
            edges[i*4]=rec
        return edges
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert rr["name"].startswith("std::_Rb_tree<") and "::find(" in rr["name"] and len(b)==200
        root_edges=external(v)
        assert set(root_edges)=={24,36,56,72,92,116,132,152,184}
        assert root_edges=={e["offset"]:e["binding"] for e in rr["edges"]}
        ws=list(struct.unpack("<50I",b))
        for off in root_edges:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<50I",*ws))==GROUP
        compare=root_edges[132]["target_va"]
        if compare not in COMPS:
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),target=compare,symbol=root_edges[132]["symbol"],reason="outside_exact_primitive_key_comparator_domain"));continue
        width,signed,symbol=COMPS[compare];assert root_edges[132]["symbol"]==symbol
        assert root_edges[184]["symbol"]=="_Unwind_Resume"
        assert root_edges[72]==root_edges[152]
        closure={};calls=[]
        def visit(t,depth):
            if t in closure:return
            n=current[t]
            assert depth<=8 and (n["machine_lift"] or n["semantic_model"]) and n["defined_symbol"]=="1"
            e=exact(t);closure[t]=e
            if t in p.deps:assert e["body_sha256"]==p.deps[t]["body_sha256"] and e["aliases"]==p.deps[t]["aliases"]
            for off,rec in external(t).items():
                calls.append((t,off,rec));visit(rec["target_va"],depth+1)
        for off,rec in root_edges.items():
            if off==184:continue
            calls.append((v,off,rec));visit(rec["target_va"],0)
        lb=root_edges[56]["target_va"]
        assert external(lb)[56]["target_va"]==compare and compare in closure
        assert not external(compare)
        # Match the primitive comparison instruction order and exact width.
        cb=raw[compare];assert len(cb)==52
        expected=(0xb9400001,0xb9400000,0x6b00003f) if width==4 else (0xf9400001,0xf9400000,0xeb00003f)
        assert struct.unpack_from("<I",cb,20)[0]==expected[0] and struct.unpack_from("<I",cb,28)[0]==expected[1] and struct.unpack_from("<I",cb,32)[0]==expected[2]
        assert struct.unpack_from("<I",cb,36)[0]==(0x1a9fa7e0 if signed else 0x1a9f27e0)
        models[v]=dict(width=width,signed=signed,compare=compare,lower_bound=lb,closure=sorted(closure),local_calls=calls,dependencies=[closure[t] for t in sorted(closure)],excluded_edge=root_edges[184])
        rows[v]=rr
    assert len(models)==33 and len(excluded)==19
    return models,rows,raw,excluded
def fixture(va,d,seed,raw):
    mode=seed//2;bias=0x40000000+((seed&1)<<32);width=d["width"];signed=d["signed"];bits=8*width
    mask=(1<<bits)-1;sign=1<<(bits-1)
    if signed:keys=[-sign,-15,-1,0,9,sign-2,sign-1]
    else:keys=[0,1,7,9,sign,mask-1,mask]
    n=0 if mode==0 else 1 if mode in (1,2,3) else 7
    if n==1:keys=[9];query=(9,8,10)[mode-1]
    elif n==0:keys=[];query=9
    else:query=keys[mode-4] if 4<=mode<=10 else ([2,8,10,sign-1,sign+1] if not signed else [-16,-14,-2,8,10])[mode-11]
    keyraw=query&mask;keys=[x&mask for x in keys]
    def order(x):return mc.lift.sign_value(x,bits) if signed else x
    nodes=[NODE+0x100*i for i in range(n)]
    root=nodes[3] if n==7 else nodes[0] if n==1 else 0
    sentinel=OBJ+8
    links={};parents={}
    def build(lo,hi,parent):
        if lo>=hi:return 0
        mid=(lo+hi)//2;v=nodes[mid];parents[v]=parent
        links[v]=(build(lo,mid,v),build(mid+1,hi,v));return v
    assert build(0,n,sentinel)==root
    obj=bytearray((seed*19+i*7)&255 for i in range(48))
    put(obj,8,0,4);put(obj,16,root,8);put(obj,24,nodes[0] if n else sentinel,8);put(obj,32,nodes[-1] if n else sentinel,8);put(obj,40,n,8)
    key=bytearray((seed*13+i*11)&255 for i in range(8));put(key,0,keyraw,width)
    regions={OBJ:bytes(obj),KEY:bytes(key)}
    values={}
    for i,node in enumerate(nodes):
        blob=bytearray((seed*17+i*23+j*7)&255 for j in range(64))
        put(blob,0,1,4);put(blob,8,parents[node],8);put(blob,16,links[node][0],8);put(blob,24,links[node][1],8);put(blob,32,keys[i],width)
        regions[node]=bytes(blob);values[node]=keys[i]
    rd=span(OBJ+16,8);v=root;candidate=sentinel;visited=[]
    while v:
        visited.append(v);rd|=span(v+32,width)|span(KEY,width)
        if order(values[v])<order(keyraw):rd|=span(v+24,8);v=links[v][1]
        else:candidate=v;rd|=span(v+16,8);v=links[v][0]
    expected=sentinel if candidate==sentinel or order(keyraw)<order(values[candidate]) else candidate
    assert expected==next((p for p,k in zip(nodes,keys) if k==keyraw),sentinel)
    closure={v:raw[v] for v in d["closure"]};slots={};bindings={};calls={}
    for own,off,rec in d["local_calls"]:
        at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec;slots[rec["slot_va"]]=rec["target_va"];calls[own+off]=at
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[OBJ,KEY],regions,rd,rd,set(),set(),{},closure,slots,qargs={})
    assert not fpsr and not writes and not imm and not tls and reads==sorted(rd)
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==expected
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items())
    assert trace.count(d["lower_bound"])==1 and trace.count(d["compare"])==len(visited)+int(candidate!=sentinel)
    assert va+184 not in trace
    assert slot_reads==sorted({r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)})
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links_return=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        own,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:assert calls[pc]==nxt;links_return.append(pc+bias+4)
        elif w==0xd65f03c0:assert links_return and nxt+bias==links_return.pop()
        elif w&0xfffffc1f==0xd61f0000:assert own in bindings and pc==own+12 and nxt==slots[bindings[own]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links_return
    vals=[va,seed,width,int(signed),sentinel,keyraw,n,*[x for p,k in zip(nodes,keys) for x in (p,k)],expected]
    return vals,dict(seed=seed,bias=bias,trace=trace,reads=reads,slot_reads=slot_reads,visited=visited,inputs=vals[:-1],result=expected)
def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,excluded=derive(data,rank,ib.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"numeric-tree-find-fixtures.txt").open("w") as f:
        f.write("gt403-numeric-tree-find-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="NumericTreeFindModel::Find",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=ib.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"numeric-tree-find-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:10]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
