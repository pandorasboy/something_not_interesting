#!/usr/bin/env python3
"""Exact nonexported particle follow managers; no defined-function credit.
Verify constructor-proven FDE identities, original signed-relative tables,
RTTI relocations and local new/delete closure. External allocator responses
are explicit synthetic bindings. No live std::function ABI claim.
"""
import argparse,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_follow as pf
from type_layout import relocation,exact_pointer,unique_defined
CASES=32
SPECS=((0xfbac88,0x180d39c,0x1d2f3a8,0xfbacdc,0xfbad3c,40),
       (0xfbad9c,0x180d3ac,0x1d2f3b8,0xfbadf0,0xfbae40,32),
       (0xfbaeb8,0x180d3bc,0x1d2f3c8,0xfbaf0c,0xfbaf5c,32))
NAMES=(b"FollowPlayerPunchingFunc",b"FollowPlayerFunc",b"FollowOwnerFunc")
DST=0x700100
SRC=0x800100
CAP=0x900100
FRESH=0xa00100
OLD=0xb00100
span,put,get=gs.span,gs.put,gs.get
def proof(image,kind):
    root,table,ti,ns,ds,size=SPECS[kind]
    fde=pf.code_pointer_proof(image)[root]
    blob=image.immutable(table,16);assert blob is not None
    targets=[table+v for v in struct.unpack("<4i",blob)]
    assert targets==[root+0x34,root+0x44,root+0x50,ds-8]
    assert all(root<=v<root+fde["size"] and v%4==0 for v in targets)
    assert struct.unpack("<I",image.file_bytes(root+0x30,4))[0]==0xd61f0100
    vt=unique_defined(image,"_ZTV");name="_ZTVN10__cxxabiv117__class_type_infoE"
    vptr=exact_pointer(image,ti,{name:vt[name]},16);assert vptr is not None
    r=relocation(image,ti+8);assert r and r.kind==1027 and r.symbol==0
    string=bytearray()
    for i in range(256):
        b=image.immutable(r.addend+i,1);assert b is not None
        string+=b
        if b==b"\0":break
    assert string[-1]==0 and NAMES[kind] in string
    assert not any(s["va"]==ti and s["section"] not in (0,0xfff1,0xfff2) and s["info"]&15==1 for s in image.symbols)
    return dict(fde=fde,table=table,table_hex=blob.hex(),targets=targets,typeinfo=ti,vptr=vptr,name_relocation=gs.asdict(r),name_hex=string.hex(),capture_size=size)
def fixture(image,kind,seed,p):
    root,table,ti,ns,ds,size=SPECS[kind];bias=0x40000000+((seed&1)<<32)
    op=[0,1,2,3,4,0xffffffff,2,3][seed%8]
    src=0 if op==1 and seed&8 else CAP
    dst=0 if op==3 and seed&8 else OLD
    source=[(0x7fc0123480000000+seed*0x1010101+j*0x102030405)&((1<<64)-1) for j in range(5)]
    initial=[(0x123456789abcdef0+seed*17+j*0x111111111111111)&((1<<64)-1) for j in range(5)]
    regions={DST:struct.pack("<Q",dst),SRC:struct.pack("<Q",src),CAP:struct.pack("<5Q",*source),FRESH:struct.pack("<5Q",*initial),OLD:bytes([0x83])*size}
    expected=dict(regions);rd=set();wr=set();extra={};closure={};bindings={};slots={};plan=[];endpoints={}
    def stub(plt,name,target,external=False):
        rec=mc.STUBS[plt];assert rec["symbol"]==name and rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target)
        slots[rec["slot_va"]]=target;bindings[plt]=rec;closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        if external:assert image.segment(target,4) is None;endpoints[target]=rec
        else:
            n,=set(n for n,_ in mc.IMAGE_SYMBOLS[1][target]);assert n in (4,112)
            closure[target]=image.file_bytes(target,n)
    def edge(at,dest,call):
        w,=struct.unpack("<I",image.file_bytes(at,4));assert w&0xfc000000==(0x94000000 if call else 0x14000000) and at+4*mc.lift.sign_value(w&0x3ffffff,26)==dest
    if op<=3:extra[bias+table+op*4]=bytes.fromhex(p["table_hex"])[op*4:op*4+4]
    if op==0:expected[DST]=struct.pack("<Q",bias+ti);wr|=span(DST,8)
    if op==1:rd|=span(SRC,8);expected[DST]=struct.pack("<Q",src);wr|=span(DST,8)
    if op==2:
        stub(0x967e70,"_Znwm",0x1778ac4);edge(ns,0x967e70,True)
        stub(0x954260,"malloc",0x21000000+0x954260,True);edge(0x1778adc,0x954260,True)
        assert hashlib.sha256(closure[0x1778ac4]).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
        plan.append((0x1778ac4,0x1778adc,0x954260,0x1778ae0,size,FRESH))
        rd|=span(SRC,8)|span(CAP,size);wr|=span(FRESH,size)|span(DST,8)
        expected[DST]=struct.pack("<Q",FRESH);expected[FRESH]=regions[CAP][:size]+regions[FRESH][size:]
    if op==3:
        rd|=span(DST,8)
        if dst:
            stub(0x96c880,"_ZdlPv",0x1776dc8);edge(ds,0x96c880,True)
            stub(0x94dac0,"free",0x21000000+0x94dac0,True);edge(0x1776dc8,0x94dac0,False)
            assert hashlib.sha256(closure[0x1776dc8]).hexdigest()=="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
            plan.append((0x1776dc8,0x1776dc8,0x94dac0,ds+4,dst,None))
    raw=image.file_bytes(root,p["fde"]["size"])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[DST,SRC,op],regions,rd,rd,wr,wr,extra,closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert not tls and fpsr==0 and u.reg_read(mc.ac.UC_ARM64_REG_X0)==0
    assert imm==([(table+op*4+i,b) for i,b in enumerate(extra[bias+table+op*4])] if op<=3 else [])
    for at,blob in expected.items():assert bytes(u.mem_read(at,len(blob)))==blob
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if pc==root+0x30:assert op<=3 and nxt==p["targets"][op]
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            dec=mc.lift.decode(w)
            if dec and dec[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*dec[3])
            else:assert nxt==pc+4
    assert not links and trace.count(root+0x30)==int(op<=3)
    alloc=next((e["argument"] for e in events if e["symbol"]=="malloc"),0)
    freed=next((e["argument"] for e in events if e["symbol"]=="free"),0)
    vals=[root,seed,kind,op,bias+ti,dst,src,FRESH,size,*source,*initial]
    result=[get(bytes(u.mem_read(DST,8)),0,8),alloc,freed,*struct.unpack("<5Q",bytes(u.mem_read(FRESH,40)))]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,fpsr=fpsr,slot_reads=slot_reads,heap_import_events=events,inputs=vals,result=result,bindings=[bindings[v] for v in sorted(bindings)])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    prior=json.loads((a.inspection/"particle-follow-evidence.json").read_text())
    assert prior["elf_sha256"]==mc.lift.SHA and len(prior["models"])==3
    a.out.mkdir();rows=[]
    with (a.out/"particle-manager-fixtures.txt").open("w") as f:
        f.write("gt403-particle-manager-v1\n")
        for kind,(root,*_) in enumerate(SPECS):
            p=proof(image,kind);assert root not in symbols and p["fde"] in prior["models"][kind]["case_evidence"][0]["fde_dependencies"]
            cases=[fixture(image,kind,seed,p) for seed in range(CASES)]
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            rows.append(dict(root=root,proof=p,cases=[e for _,e in cases]))
    (a.out/"particle-manager-evidence.json").write_text(json.dumps(dict(elf_sha256=mc.lift.SHA,source_artifact=16545144502,coverage_credit=0,dependencies=rows,native_cases=96),indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
