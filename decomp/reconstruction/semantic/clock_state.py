#!/usr/bin/env python3
"""Independent named timing, animation and render-state contracts.

Exact root/closure bodies; conditional initialized singleton and explicit
object fixtures. No imported/native callee substitution, allocation,
interposition, concurrency, pointer ownership or live ABI assumption.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
ac=mc.ac
MASK=gs.MASK
OBJ=gs.OBJ
APP=gs.APP
OTHER=0x700100
GOT=gs.GOT
CASES=32
CATALOG=16497628193
INSPECTION=16498669451
ROOTS={
 0xd948d4:("IsTimeOver",0),
 0xd97814:("TimeLastPicketWasSentInMS",1),
 0x10ecb18:("BossOnHit",2),
 0x10dcd24:("UpdateEndTime",3),
 0x1089b8c:("TransformationTime",4),
 0x1089d64:("OnJustToggledTransformation",5),
 0x102c1d0:("DoomStaffOnKilled",6),
 0xd94cac:("TextOnDisable",7),
 0x11b8984:("GetAudioTimer",8),
 0x11b867c:("CanPlayJazzAudioAgain",9),
 0xd96b1c:("SetPunch",10),
 0x10d29a8:("SetShowFindItemArrow",11),
 0xff74e8:("RaptorLegsOnDeath",12),
 0x11146e8:("SpringyLegsOnDeath",13),
 0x1209950:("BraidedGoldenHairUpdate",14),
 0x11e2c9c:("GetCurrentBranchesFrame",15),
 0x1048554:("TorchOfEnlightenmentUpdate",16),
 0x10e859c:("ProjectileIsAlive",17),
 0xbf4f30:("CanSendAnimPacketAgain",18),
 0xbf4f80:("CanUseItemAgain",19),
 0x120129c:("GermanShepherdUpdate",20),
 0x11cda30:("UpdateShamrocksTicks",21),
 0xd97610:("TimeSinceLastPacket",22),
 0xa6d470:("GetTick",23),
}
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
def signed(x):return x if x<0x80000000 else x-(1<<32)
def quotient(a,b):return a//b if b else 0
def remainder(a,b):return a%b if b else a
def sdiv(a,b):return (abs(a)//b)*(-1 if a<0 else 1) if b else 0

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,17,149,150,0x7fffffff,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,1234,0,149,151,0x80000000,1,0][seed%8]
    if kind in (4,5,8,9):
        t0=1000+125*seed;t1=3000+250*seed
    flag=seed//8%2;tick=t0 if flag else t1
    base=t0 if kind in (0,7,22) else t1 if kind in (18,19) else tick
    old=[0,base,(base-1)&MASK,(base+1)&MASK][seed//4%4]
    if kind in (8,9):old=(tick-[0,125,250,500,1000,1500,2000,4000][seed%8])&MASK
    duration=[0,1,150,0xffffffff,0x80000000,21,0x7fffffff,7][seed%8]
    count=[0,1,2,3,4,5,8,11][seed%8]
    divisor=[0,1,2,3,4,100,250,1000][seed//2%8]
    enabled=seed%2;action=[0,4,5,255][seed%4]
    delta=(seed*0x10000001)&MASK
    protocol=[0,999998,999999,1000000,0x7fffffff,0xffffffff,0x80000000,7][seed%8]
    system=[0,1,2,0xffffffff][seed%4]
    x,y,z,w=[float((seed*m+n)%19-9) for m,n in ((3,1),(5,2),(7,3),(11,4))]
    if kind==4:x=float(tick+[-8,0,4,-1][seed%4])
    threshold=[0.,0.125,0.25,0.5,1.,1.5,2.,4.][seed//2%8]
    a=bytearray(((i*13+seed*17)&255) for i in range(0x400))
    b=bytearray(((i*7+seed*11)&255) for i in range(0x2a00))
    app=bytearray(0x1048)
    put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(app,0x1e8,delta);put(app,0xfc8,protocol)
    args=[OBJ,enabled,duration];ret=None;floatret=False;fields=[]
    read=set();write=set();regions={};expected={}
    def rd(off,n,at=OBJ):read.update(span(at+off,n))
    def wr(off,v,n=4,at=OBJ):
        put(expected[at],off,v,n);write.update(span(at+off,n))
    def singleton():
        regions[bias+GOT]=(bias+binding["target_va"]).to_bytes(8,"little")
        regions[bias+binding["target_va"]]=APP.to_bytes(8,"little")
        regions[APP]=bytes(app)
        read.update(span(bias+GOT,8)|span(bias+binding["target_va"],8))
    def clock(mode="active"):
        singleton()
        if mode=="active":
            read.update(span(APP+0x1e4,1));off=0x1cc if flag else 0x1d4
        else:off=0x1cc if mode=="first" else 0x1d4
        read.update(span(APP+off,4))
    def seedobj(off,v,n=4,at=OBJ):put(a if at==OBJ else b,off,v,n)
    def output(*xs):
        for x in xs:
            fields.append((OBJ,*x) if len(x)==2 else x)
    # Initialize only semantically relevant inputs; all other bytes are
    # deterministic canaries and must be preserved.
    if kind==0:seedobj(0xc,old)
    elif kind==1:seedobj(8,old)
    elif kind==2:seedobj(0x3cc,duration)
    elif kind==3:seedobj(0,duration)
    elif kind==4:seedobj(8,fbits(x))
    elif kind==6:
        args=[OBJ,OTHER];seedobj(0x1d30,fbits(x),at=OTHER);seedobj(0x1d34,fbits(y),at=OTHER)
    elif kind==7:
        seedobj(0x4d,enabled,1);seedobj(8,OTHER,8);seedobj(0x1c,old,at=OTHER)
    elif kind in (8,9):seedobj(0x128,old);seedobj(0x12c,fbits(threshold))
    elif kind==11:seedobj(4,duration)
    elif kind in (12,13):
        seedobj(8,OTHER if enabled else 0,8)
        seedobj(0x1c68,fbits(x),at=OTHER);seedobj(0x1c6c,fbits(y),at=OTHER)
        seedobj(0x1c48,fbits(z),at=OTHER);seedobj(0x1c4c,fbits(w),at=OTHER)
        seedobj(0x2c,old);seedobj(0x30,duration);seedobj(0x34,count)
    elif kind==14:
        args=[OBJ,divisor];seedobj(0x10,0x800100,8);seedobj(0x18,0x800100+count*8,8)
    elif kind==15:args=[OBJ,OTHER,old];seedobj(0x130,divisor)
    elif kind==16:
        seedobj(0x18,OTHER if enabled else 0,8);seedobj(0xd0,0x800100,8)
        seedobj(0xd8,0x800100+count*8,8);seedobj(0x120,divisor);seedobj(0x100,old)
    elif kind==17:seedobj(0x24,old)
    elif kind in (18,19):seedobj(0xd0 if kind==18 else 0xd4,old)
    elif kind==20:
        seedobj(0x18,OTHER,8);seedobj(0x1d38,action,1,at=OTHER);seedobj(0x120,divisor)
    elif kind==21:seedobj(8,duration);seedobj(0xc,old)
    elif kind==22:seedobj(0xc0,old)
    elif kind==23:args=[system]
    regions[OBJ]=bytes(a);expected[OBJ]=bytearray(a)
    if kind in (6,7,12,13,20):
        regions[OTHER]=bytes(b);expected[OTHER]=bytearray(b)

    if kind==0:clock("first");rd(0xc,4);ret=int(old<t0)
    elif kind==1:clock();rd(8,4);ret=(tick-old)&MASK
    elif kind==2:clock();rd(0x3cc,4);wr(0x3c8,(tick+duration)&MASK);output((0x3c8,4))
    elif kind==3:clock();rd(0,4);wr(4,(tick+duration)&MASK);output((4,4))
    elif kind==4:clock();rd(8,4);ret=int(float(tick)-x)&MASK
    elif kind==5:
        clock();wr(0x4c,1,1);wr(8,fbits(float(tick)));output((0x4c,1),(8,4))
    elif kind==6:
        clock();rd(0x1d30,8,OTHER);wr(0x18,OTHER,8);rd(0x18,8)
        wr(0x2630,fbits(x),at=OTHER);wr(0x2634,fbits(y),at=OTHER);wr(0x291c,tick,at=OTHER)
        output((0x18,8),(OTHER,0x2630,4),(OTHER,0x2634,4),(OTHER,0x291c,4))
    elif kind==7:
        rd(0x4d,1)
        if enabled:clock("first");wr(0x4d,0,1);rd(8,8);wr(0x1c,(t0+1000)&MASK,at=OTHER)
        output((0x4d,1),(OTHER,0x1c,4))
    elif kind in (8,9):
        clock();rd(0x128,4)
        assert image.immutable(0x17e8fc4,4)==struct.pack("<f",1000.)
        elapsed=((tick-old)&MASK)/1000.
        if kind==8:ret=fbits(elapsed);floatret=True
        else:rd(0x12c,4);ret=int(elapsed>threshold)
    elif kind==10:
        wr(0x10,enabled,1)
        if enabled:clock()
        wr(0x24,tick if enabled else 0);output((0x10,1),(0x24,4))
    elif kind==11:
        clock();rd(4,4);wr(8,enabled,1);wr(0x18,0,8);wr(0x20,0,1);wr(0x24,0);wr(0x28,(tick+duration)&MASK)
        output((8,1),(0x18,8),(0x20,1),(0x24,4),(0x28,4))
    elif kind in (12,13):
        rd(8,8)
        if enabled:
            rd(0x1c68,8,OTHER);rd(0x1c48,8,OTHER);clock()
            wr(0x2c,fbits(x+z));wr(0x30,fbits(y+w));wr(0x34,tick)
        output((0x2c,4),(0x30,4),(0x34,4))
    elif kind==14:
        clock();rd(0x10,16);wr(8,remainder(quotient(tick,divisor),count));output((8,4))
    elif kind==15:
        clock();rd(0x130,4);ret=max(0,min(3,sdiv(signed((tick-old)&MASK),divisor)))
    elif kind==16:
        rd(0x18,8)
        if enabled:
            clock();rd(0xd0,16);rd(0x120,4);wr(0x100,remainder(quotient(tick,divisor),count))
        output((0x100,4))
    elif kind==17:
        singleton();read.update(span(APP+0xfc8,4));ret=0
        if signed(protocol)>=999999:clock();rd(0x24,4);ret=int(tick<old)
    elif kind in (18,19):
        off=0xd0 if kind==18 else 0xd4
        clock("second");rd(off,4);ret=int(old<=t1)
        if ret:wr(off,(t1+(80 if kind==18 else 333))&MASK)
        output((off,4))
    elif kind==20:
        clock();rd(0x18,8);rd(0x1d38,1,OTHER);rd(0x120,4)
        wr(0x128,quotient(tick,divisor)%(2 if action==4 else 3));output((0x128,4))
    elif kind==21:
        clock();rd(0xc,4)
        if old!=tick:
            read.update(span(APP+0x1e8,4));rd(8,4);wr(8,(duration+delta)&MASK);wr(0xc,tick)
        output((8,4),(0xc,4))
    elif kind==22:clock("first");rd(0xc0,4);ret=(t0-old)&MASK
    else:clock("first" if system==0 else "second");ret=t0 if system==0 else t1

    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write)
    for at,blob in regions.items():
        assert bytes(u.mem_read(at,len(blob)))==expected.get(at,blob),("full region",root,seed,at)
    if ret is not None:
        observed=u.reg_read(ac.UC_ARM64_REG_Q0)&MASK if floatret else u.reg_read(ac.UC_ARM64_REG_X0)
        assert observed==ret,("return",root,seed,observed,ret)
    else:observed=0
    assert not tls
    assert immutable==([(0x17e8fc4+i,b) for i,b in enumerate(struct.pack("<f",1000.))] if kind in (8,9) else [])
    vals=[root,seed,kind,t0,t1,flag,old,duration,count,divisor,enabled,action,delta,protocol,system,
          fbits(x),fbits(y),fbits(z),fbits(w),fbits(threshold),observed,
          *[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]]
    evidence=dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slots,
                  immutable=immutable,tls=tls,fpsr=fpsr,inputs=vals[:20],result=vals[20:],**proof)
    return vals,evidence

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data)
    mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23412
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"clock-method-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==31
    inspection={r["va"]:r for r in inspected["roots"]}
    assert not set(ROOTS)&set(gs.ROOTS)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"clock-state-fixtures.txt").open("w") as f:
        f.write("gt403-clock-state-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            size=r["size"];assert {s for s,_ in symbols[root]}=={size}
            assert text[3]<=root<root+size<=text[3]+text[5] and root+size<=mc.NEXT_START.get(root,root+size)
            raw=image.file_bytes(root,size)
            assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=str(e)));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ClockStateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,domain="initialized synthetic singleton and bounded objects; exact local PLT bindings; no imports",
        models=accepted,rejected=rejected,native_cases=len(accepted)*CASES)
    (a.out/"clock-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["name"],r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
