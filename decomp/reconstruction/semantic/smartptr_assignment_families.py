#!/usr/bin/env python3
"""Bulk original SmartPtr copy assignment. Equal-pointer/no-op or
uncontended increment of a surviving source, exchange of destination,
nonterminal release of its previous owner. Exact per-specialization
copy helper and original compare/exchange/decrement closure.
No concurrent behavior, terminal dispatch or general object ABI."""
import argparse,collections,csv,hashlib,json,pathlib,struct,traceback
import scale_family_evidence as sc
import bulk_shared_families as bf
from bulk_shared_families import sd,mc
from unicorn import arm64_const as ac
CATALOG=sc.CATALOG
INSPECTION=bf.INSPECTION
INSPECT_SHA=bf.INSPECT_SHA
SKELETON="46e411db2fd77039d9d622e1e6ddc9dfd0d29b90ca08054fe61ea85f63f051b0"
CAS=0x140614c
CASES=16
SOURCE=0x900100
CTRL=(0xa00100,0xb00100)
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,report):
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==CATALOG and report["coverage_credit"]==0
    g,=[g for g in report["groups"] if g["skeleton_sha256"]==SKELETON]
    assert g["count"]==len(g["members"])==67
    deps={r["va"]:r for r in report["bounded_direct_dependencies"]}
    def body(va,size,sha=None):
        assert {n for n,_ in symbols[va]}=={size} and 4<=size<=512 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert len(raw)==size
        if sha:assert digest(raw)==sha
        return raw
    def edge(raw,va,off,rec):
        w,=struct.unpack_from("<I",raw,off)
        assert w&0xfc000000==0x94000000 and va+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt"
    dec_ref=body(bf.DECREF,72,bf.DECREF_SHA);dec=body(bf.DEC,40,"6e2b8a8cedd3bfb000697f021872049ff613d45bce05395bc355b436acbf7123")
    e,=deps[bf.DECREF]["edges"];assert e["offset"]==20
    decrement=e["binding"];assert decrement["target_va"]==bf.DEC and decrement["symbol"]=="_ZN11ubiservices6Atomic9decrementERVi"
    edge(dec_ref,bf.DECREF,20,decrement)
    assert any(n=="_ZN11ubiservices6Atomic15exchangeIfEqualERViii" for _,n in symbols[CAS])
    size,={n for n,_ in symbols[CAS]};assert 4<=size<=128
    cas=body(CAS,size)
    # Exact original leaf, no calls or indirect branches; all conditional
    # targets must remain inside this defined extent. Its standalone machine
    # credit is historical, not re-counted here.
    for i,(w,) in enumerate(struct.iter_unpack("<I",cas)):
        assert w&0x7c000000!=0x14000000 and w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
        if w==0xd65f03c0:assert 4*i==size-4
        op=mc.lift.decode(w)
        if op and op[0] in mc.lift.BRANCHES:assert 0<=i+op[3]<size//4
    raws={bf.DECREF:dec_ref,bf.DEC:dec,CAS:cas};rows={};desc={};copy_shape=None
    for r in g["members"]:
        va=r["va"];assert r["size"]==120 and r["aliases"]==sorted(n for _,n in symbols[va]) and r["name"].startswith("ubiservices::SmartPtr<") and ">::operator=(" in r["name"] and not r["candidate_relocated_adrp_ldr_references"]
        raw=body(va,120,r["body_sha256"]);raws[va]=raw
        assert [e["offset"] for e in r["edges"]]==[64,80,104]
        cp,ex,dr=[e["binding"] for e in r["edges"]]
        assert cp["symbol"].startswith("_ZN11ubiservices8SmartPtrI") and "22atomicCopyAndIncrement" in cp["symbol"]
        assert ex["symbol"].startswith("_ZN11ubiservices6Atomic8exchange") and dr["symbol"]=="_ZN11ubiservices16RefCountedObject11decRefCountEv" and dr["target_va"]==bf.DECREF
        norm=list(struct.unpack("<30I",raw))
        for off,rec in ((64,cp),(80,ex),(104,dr)):
            edge(raw,va,off,rec);norm[off//4]&=0xfc000000
        assert digest(struct.pack("<30I",*norm))==SKELETON
        target=cp["target_va"];p=deps[target]
        assert p["size"]==176 and not p["candidate_relocated_adrp_ldr_references"] and [e["offset"] for e in p["edges"]]==[124]
        cr=body(target,176,p["body_sha256"]);raws[target]=cr
        cb=p["edges"][0]["binding"];assert cb["target_va"]==CAS and cb["symbol"]=="_ZN11ubiservices6Atomic15exchangeIfEqualERViii"
        edge(cr,target,124,cb)
        cw=list(struct.unpack("<44I",cr));cw[31]&=0xfc000000
        normalized=digest(struct.pack("<44I",*cw))
        if copy_shape is None:
            assert target==0x155dd98 and p["body_sha256"]=="9fb57e66c9176eb3bf8add5ffb9540fdc0d5fd2251d0377824c12081a4aa7aa4"
            copy_shape=normalized
        assert normalized==copy_shape
        exva=ex["target_va"];assert deps[exva]["body_sha256"]==bf.EXCHANGE_SHA
        raws[exva]=body(exva,44,bf.EXCHANGE_SHA)
        rows[va]=r;desc[va]=dict(copy=cp,exchange=ex,decref=dr,cas=cb,decrement=decrement,copy_sha256=digest(cr),copy_skeleton=copy_shape,cas_size=size,cas_sha256=digest(cas))
    assert len(rows)==67 and len({d["copy"]["target_va"] for d in desc.values()})==67
    return desc,raws,rows
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;A,B=CTRL
    old,new=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))[mode]
    ca=(2,3,1,17,2,0x7ffffffe,7,2)[mode];cb=(3,17,2,3,1,0x7fffffff,2,0x7ffffffe)[mode]
    self=bytearray((i*13+seed*17)&255 for i in range(32));source=bytearray((i*7+seed*11)&255 for i in range(32))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    sd.put(self,0,old,8);sd.put(source,0,new,8);sd.put(blocks[0],8,ca);sd.put(blocks[1],8,cb)
    want=bytearray(self);expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=sd.span(base,8)|sd.span(SOURCE,8);wr=set();slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    if old!=new:
        stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base,8);sd.put(want,0,new,8)
        if new:
            j=CTRL.index(new);count=sd.get(expected[j],8);assert 0<count<0x7fffffff
            rd|=sd.span(new+8,4);wr|=sd.span(new+8,4);sd.put(expected[j],8,count+1);stub(d["cas"])
        if old:
            j=CTRL.index(old);count=sd.get(expected[j],8);assert count>=2
            rd|=sd.span(old+8,4);wr|=sd.span(old+8,4);sd.put(expected[j],8,count-1);stub(d["decref"]);stub(d["decrement"])
    result=mc.execute(va,raw,seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,32))==want and bytes(u.mem_read(SOURCE,32))==source and u.reg_read(ac.UC_ARM64_REG_X0)==base
    for p,b in zip(CTRL,expected):assert bytes(u.mem_read(p,32))==b
    assert trace.count(d["copy"]["target_va"])==trace.count(d["exchange"]["target_va"])==int(old!=new)
    assert trace.count(CAS)==int(old!=new and bool(new))
    assert trace.count(bf.DECREF)==trace.count(bf.DEC)==int(old!=new and bool(old)) and bf.DECREF+60 not in trace
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            o=mc.lift.decode(w)
            if o and o[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*o[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,base,*CTRL,*self,*source,*blocks[0],*blocks[1]]
    out=[*want,*expected[0],*expected[1],base]
    return vals+out,dict(seed=seed,bias=bias,old=old,new=new,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==sc.INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=a.inspection/"scale-family-evidence.json";assert digest(p.read_bytes())==INSPECT_SHA
    descriptors,raws,rows=derive(image,text,symbols,json.loads(p.read_bytes()))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"smartptr-assignment-families-fixtures.txt").open("w") as f:
        f.write("gt403-smartptr-assignment-families-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed,raws) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=n["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),body_sha256=digest(raws[va]),model="SmartPtrAssignmentFamiliesModel::Assign",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="initialized disjoint source/destination handles; null, same owner or two disjoint owners; source positive count < INT_MAX, previous destination count >=2 when released; original uncontended atomic compare-exchange and decrement; no terminal virtual dispatch or concurrency")
    (a.out/"smartptr-assignment-families-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected[:10]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==67 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
