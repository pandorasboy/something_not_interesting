#!/usr/bin/env python3
"""Named game methods with exact original local closures and initialized app state.

Only an already initialized singleton is modeled. GOT identity is verified;
the singleton pointer and app fields are explicit synthetic writable state.
No allocation, process initialization, import substitution or ABI claim.
"""
import argparse,csv,hashlib,json,math,pathlib,struct
from dataclasses import asdict
import matrix_closure as mc

ac=mc.ac
CASES=32
CATALOG=16497628193
INSPECTION=16497258404
ROOTS={
 0xe254ac:("SetColorOverride",0),
 0xdf66a0:("ResetStopDancingTimer",1),
 0xdf665c:("StopDancingIfTimerIsUp",2),
 0xdb81f0:("CanPlayAudioAgain",3),
 0xdced30:("GetBurritoBronchoChairFrame",4),
 0xe2de30:("IsNoArmByBCape",5),
 0xdba48c:("GetDistanceFromWorldPos",6),
 0xdc7d54:("ItemGoesInFront",7),
}
GOT=0x1dfd0e8
MASK=0xffffffff
OBJ=0x300100
APP=0x400100
ITEMS=0x500100
POINT=0x600100

def span(at,n):return set(range(at,at+n))
def put(buf,off,value,n=4):buf[off:off+n]=int(value).to_bytes(n,"little")
def get(buf,off,n=4):return int.from_bytes(buf[off:off+n],"little")
def fbits(value):return struct.unpack("<I",struct.pack("<f",value))[0]
def fval(value):return struct.unpack("<f",struct.pack("<I",value))[0]
def global_binding(image):
    rels=image.reloc_by_offset[GOT]
    assert len(rels)==1
    r=rels[0]
    if r.kind==1027 and r.symbol==0:
        va=r.addend;symbol=None
    else:
        assert r.kind in (257,1025) and r.symbol and r.addend==0
        symbol=image.symbols[r.symbol]
        assert symbol["section"] not in (0,0xfff1,0xfff2) and symbol["info"]&15==1 and symbol["size"]>=8
        va=symbol["va"]
    seg=image.segment(va,8)
    assert seg and seg[4]&2 and va%8==0 and va!=GOT
    return dict(relocation=asdict(r),symbol=symbol,target_va=va)

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,17,149,150,0x7fffffff,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,1234,0,149,151,0x80000000,1,0][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    duration=[0,1,150,0xffffffff,0x80000000,21,0x7fffffff,7][seed%8]
    old=[0,tick,(tick-1)&MASK,(tick+1)&MASK][seed//4%4]
    color=(0x12345678+seed*0x10203)&MASK
    item=[0x217f,0x2180,0x2186,0x2187][seed%4]
    limit=[0,1,3,0xffffffff][seed//4%4]
    count=1+seed%7;divisor=[1,2,3,10,0xffffffff,0,7,11][seed%8]
    dance=seed*7%256
    # x0/x1 are pointer-backed for distance. Exact finite dyadic Pythagorean
    # deltas cover sign, zero and operand order without an exceptional sqrt.
    px,py=(seed%5-2)*4,(seed%7-3)*2
    dx,dy=[(0,0),(3,4),(-3,4),(5,-12),(0,-7),(8,15),(-6,-8),(1.5,2)][seed%8]
    x,y=px+dx,py+dy
    idx=seed%3;itemflag=(seed*19)&255
    ob=bytearray(((i*13+seed*17)&255) for i in range(0x2d00))
    app=bytearray(0x1048);items=bytearray(3*0x470);point=struct.pack("<ff",px,py)
    put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(app,0xa20,ITEMS,8);put(app,0xa28,ITEMS+len(items),8)
    put(items,idx*0x470+0x43,itemflag,1)
    put(ob,0x2704,old);put(ob,0x1d38,dance,1);put(ob,0x130,old)
    put(ob,0x2898,old);put(ob,0x2614,limit);put(ob,0x28b0,item,2)
    put(ob,8,fbits(x));put(ob,12,fbits(y))
    before=bytes(ob);want=bytearray(before);regions={OBJ:before}
    read=set();write=set();args=[OBJ,duration,color];ret=None;floatret=False
    def rd(off,n):read.update(span(OBJ+off,n))
    def wr(off,v,n=4):put(want,off,v,n);write.update(span(OBJ+off,n))
    def singleton():
        regions[bias+GOT]=(bias+binding["target_va"]).to_bytes(8,"little")
        regions[bias+binding["target_va"]]=APP.to_bytes(8,"little")
        regions[APP]=bytes(app)
        read.update(span(bias+GOT,8)|span(bias+binding["target_va"],8))
    def clock():
        singleton()
        read.update(span(APP+0x1e4,1)|span(APP+(0x1cc if flag else 0x1d4),4))
    fields=[]
    if kind==0:
        clock();wr(0x1de4,(tick+duration)&MASK);wr(0x1de8,color);fields=[(0x1de4,4),(0x1de8,4)]
    elif kind==1:
        clock();wr(0x2704,(tick+duration)&MASK);fields=[(0x2704,4)]
    elif kind==2:
        rd(0x2704,4)
        if old:
            clock()
            if old<tick:wr(0x1d38,0,1);wr(0x2704,0)
        fields=[(0x2704,4),(0x1d38,1)]
    elif kind==3:
        rd(0x130,4);clock();ret=int(old<tick)
        if ret:wr(0x130,(tick+150)&MASK)
        fields=[(0x130,4)]
    elif kind==4:
        args=[OBJ,count,divisor];clock()
        frame=(tick//divisor if divisor else 0)%6
        ret=frame if frame<count else (count-2-frame%count)&MASK
    elif kind==5:
        rd(0x28b0,2);ret=0
        if 0x2180<=item<=0x2186:
            clock();rd(0x2898,4)
            if old:rd(0x2614,4);ret=int(((tick-old)&MASK)>=limit)
    elif kind==6:
        args=[OBJ,POINT];regions[POINT]=point;rd(8,8);read.update(span(POINT,8))
        floatret=True;ret=fbits(math.sqrt(dx*dx+dy*dy))
    else:
        args=[OBJ,idx];singleton();regions[ITEMS]=bytes(items)
        read.update(span(APP+0xa20,16)|span(ITEMS+idx*0x470+0x43,1))
        ret=(itemflag>>5)&1
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,write,write)
    actual=bytes(u.mem_read(OBJ,len(before)))
    assert actual==want,("object bytes",root,seed)
    for at,blob in regions.items():
        if at!=OBJ:assert bytes(u.mem_read(at,len(blob)))==blob
    if ret is not None:
        observed=u.reg_read(ac.UC_ARM64_REG_Q0)&MASK if floatret else u.reg_read(ac.UC_ARM64_REG_X0)
        assert observed==ret,("return",root,seed,observed,ret)
    else:observed=0
    assert fpsr==0 and not immutable
    vals=[root,seed,kind,t0,t1,flag,duration,old,color,item,limit,count,divisor,dance,
          fbits(x),fbits(y),fbits(px),fbits(py),idx,itemflag,observed,
          *[get(actual,off,n) for off,n in fields]]
    evidence=dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slots,tls=tls,
                  fpsr=fpsr,inputs=vals[:20],result=vals[20:],**proof)
    return vals,evidence

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data)
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=global_binding(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23412
    with (a.catalog/"native-functions.tsv").open() as f:
        native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"game-method-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==29
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"game-state-fixtures.txt").open("w") as f:
        f.write("gt403-game-state-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root]
            assert n["name"]==r["name"] and name in r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            size=r["size"];assert {s for s,_ in symbols[root]}=={size}
            assert text[3]<=root<root+size<=text[3]+text[5] and root+size<=mc.NEXT_START.get(root,root+size)
            raw=image.file_bytes(root,size)
            assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=str(e)));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="GameStateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,domain="initialized synthetic singleton state; exact local PLT bindings; no allocation or imports",
        models=accepted,rejected=rejected,native_cases=len(accepted)*CASES)
    (a.out/"game-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["name"],r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
