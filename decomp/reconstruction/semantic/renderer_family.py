#!/usr/bin/env python3
"""Initialized shared renderer family, exact native closure and named models.

Only the previously verified initialized base animation flags are admitted.
Uninitialized virtual calls, particle construction and general live object
layouts are excluded. All regions and their canaries are compared, with
exact read/write sets, original immutable constants, and typed synthetic
writable static descriptors distinguished in the evidence.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16515872869
INSPECTION=16518245139
ROOTS={
 0x103ab78:("BowUpdate",0),
 0x1152878:("CrystalOfHoaUpdate",1),
 0x11db2e4:("RabbitTopHatUpdate",2),
 0x11fa80c:("MurfHoodUpdate",3),
 0x1026e4c:("ParticlesOnHandUpdateInitialized",4),
 0x10272a0:("DatingDandysHairUpdateInitialized",4),
 0x102cdd8:("GiantFallingShamrockUpdateInitialized",5),
 0x102dbf4:("ExecutionerAxeUpdateInitialized",5),
 0x1033280:("WalkmanUpdateInitialized",5),
 0x1048d04:("TurkeySuckerUpdateInitialized",5),
 0x10fc6b8:("CandyCaneScytheUpdateInitialized",5),
 0x101fa58:("FullPantsShoesUpdate",6),
 0x1017bb0:("HShakingWeaponUpdate",7),
 0x118c414:("CandyCaneCruiserUpdate",8),
 0x11cc160:("RainbowCloudRiderUpdate",8),
 0x1020f64:("ASpiritOverlayUpdate",9),
 0x1029994:("MiningMechUpdate",10),
 0xff7ad4:("DefaultOverlayUpdate",11),
 0x1187748:("ShadowCubesAuraUpdate",12),
 0x101c6fc:("PhoenixHairUpdate",13),
 0x11f9d74:("PearlButterflyWingsUpdate",14),
 0x107dc0c:("BeowulfBladeUpdate",15),
 0x102f494:("BongoDrumUpdateWithoutLinkedAvatar",16),
 0x102624c:("HeartLocketUpdateInitialized",17),
}
OTHER=0x700100
A=0x900100
B=0xa00100
DATA=0xb00100
VEC=0xd00100
STATIC=(0x1f1cc18,0x1f1cc30)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def signed(x):return x if x<0x80000000 else x-(1<<32)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4]
    count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed%4]
    cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    action=[0,1,2,4,255,4,2,0][seed//2%8]
    present=int(seed%7!=0) if kind in (0,1,6,9,10,12,15,16) else 1
    moving=[0.,.25,-1.,1.,0.,-3.,2.,4.][seed%8]
    ground=seed//2%2;blocked=seed//4%2
    initbyte=1+(seed*7)%255
    oldframe=[0,1,2,0xffffffff,0x80000000,7,8,0x12345678][seed%8]
    oldalt=(oldframe+7)&MASK
    if kind==15:
        oldframe=seed%count if count else 0
        cached=count
    item=0x148e if seed//2%2 else 0x148d
    avatarflags=((seed%16)<<28)|((seed%2)<<22)
    oldcolor=(seed*0x4050607+0x1234)&MASK
    rowbyte=(seed*19)&255;itemdiv=(seed*17+3)&MASK
    oldshake=(seed*11+3)&255
    phase=float(seed%9-4)*.25
    statcount=[0,1,3,7][seed//4%4]
    vecwords=[((seed+1)*0x1020304+i*0x80001001)&MASK for i in range(16)]
    oldmotion=[(seed*0x112233+i*0x556677)&MASK for i in range(4)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    data=bytearray(0x100)
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor);put(a,0x118,oldcolor)
    put(a,0x18,OTHER if present else 0,8);put(a,0x28,DATA,8);put(a,0x24,item)
    put(a,0x125,initbyte,1);put(a,0x134,1,1);put(a,0x130,oldshake,1)
    put(a,0x128,VEC,8);put(a,0x140,vecwords[0]);put(a,0x144,vecwords[1])
    put(b,0x1d38,action,1);put(b,0x1c50,fbits(moving));put(b,0x1c78,ground,1);put(b,0x1c3e,blocked,1)
    put(b,0x1c3c,avatarflags);put(b,0x1c3e,blocked,1) # preserve explicit byte test
    avflags=get(b,0x1c3c)
    put(b,0x1c44,avatarflags)
    put(b,0x24f8,0,8);put(b,0x2504,fbits(phase))
    for i,v in enumerate(oldmotion):put(b,0x1da0+i*4,v)
    put(data,0x30,rowbyte,1);put(data,0xc4,itemdiv)
    regions={};expected={};read=set();write=set();static=[];actual_immutable={};called=False
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():
        singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def constant(va,n):
        blob=image.immutable(va,n);assert blob is not None
        actual_immutable.update({va+i:v for i,v in enumerate(blob)})
        return int.from_bytes(blob,"little")
    def base():
        nonlocal called
        called=True
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108);d=cur(gs.OBJ,0x120)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,d,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,d,n2))
    def avatar():
        rd(gs.OBJ,0x18,8);return present
    def act():
        rd(OTHER,0x1d38,1);return action
    region(gs.OBJ,a);region(OTHER,b);region(DATA,data)
    region(A,struct.pack("<16I",*vecwords));region(VEC,struct.pack("<16I",*vecwords))
    aux=0
    if kind==0:
        if avatar():base()
    elif kind==1:
        if avatar():
            rd(OTHER,0x1c3e,1)
            if not blocked:base()
    elif kind==2:
        assert avatar();wr(gs.OBJ,0x120,100 if act()==4 else 200);base()
    elif kind==3:
        base();assert avatar();rd(OTHER,0x1c44,4);wr(gs.OBJ,0x100,1^((avatarflags>>22)&1))
    elif kind in (4,5):
        rd(gs.OBJ,0x125,1) if kind==4 else rd(gs.OBJ,0x78,8)
        base()
    elif kind==6:
        if avatar():
            rd(OTHER,0x1c50,4);c=1
            if moving!=0:
                rd(OTHER,0x1c78,1)
                if ground:rd(gs.OBJ,0xd0,16);c=count
            wr(gs.OBJ,0x108,c)
        base()
    elif kind==7:
        base();assert avatar()
        v=0
        if act()==4:rd(gs.OBJ,0x125,1);v=initbyte
        wr(gs.OBJ,0x130,v,1)
    elif kind==8:
        base();assert avatar()
        if act()!=2:
            rd(OTHER,0x1c3e,1)
            if not blocked:wr(OTHER,0x1da0,0,16)
    elif kind==9:
        base()
        if avatar():
            rd(gs.OBJ,0xd0,16);v=int(act()==4);wr(gs.OBJ,0x100,v)
            if v>=count:wr(gs.OBJ,0x100,0)
    elif kind==10:
        base()
        if avatar():
            for off,frameoff,n in ((0xd0,0x100,count),(0xe8,0x104,n2)):
                rd(gs.OBJ,off,16);rd(gs.OBJ,frameoff,4)
                if signed(cur(gs.OBJ,frameoff))>=n:wr(gs.OBJ,frameoff,0)
    elif kind==11:
        base();rd(gs.OBJ,0x24,4)
        if item==0x148e:
            assert avatar();rd(OTHER,0x1c3c,4)
            for i,c in enumerate((0xff40ffff,0xff407fff,0x7fffffff,0x7fff40ff)):
                if avflags&(1<<(28+i)):wr(gs.OBJ,0x118,c)
    elif kind==12:
        if avatar() and act()==4:aux=constant(0x1820990,4);d=aux
        else:rd(gs.OBJ,0x28,8);rd(DATA,0xc4,4);d=itemdiv
        wr(gs.OBJ,0x120,d);base()
    elif kind==13:
        base();singleton();rd(gs.APP,0x1cc,4);rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x128,8)
        i=(t0//divisor if divisor else 0)&3
        rd(VEC,8*i,8);wr(gs.OBJ,0x140,vecwords[2*i]);wr(gs.OBJ,0x144,vecwords[2*i+1])
    elif kind==14:
        assert avatar();va=STATIC[int(act()==2)]
        static.append(rext.static_provenance(image,va));region(bias+va,struct.pack("<QQ",VEC,VEC+8*statcount))
        rd(bias+va,0,16);wr(gs.OBJ,0x128,bias+va,8);wr(gs.OBJ,0x108,statcount);base()
    elif kind==15:
        if avatar():
            base();rd(gs.OBJ,0xd0,16)
            if count:
                act();rd(gs.OBJ,0x28,8);rd(DATA,0x30,1);rd(gs.OBJ,0x100,4)
                i=cur(gs.OBJ,0x100);assert i<count;wr(A,8*i,rowbyte+int(action==4))
    elif kind==16:
        if avatar():base();rd(gs.OBJ,0x18,8);rd(OTHER,0x24f8,8)
    else:
        rd(gs.OBJ,0x134,1);assert avatar()
        aux=constant(0x17e4b14,4);rd(OTHER,0x1c50,4)
        still=abs(moving)<=fval(aux)
        if still:rd(OTHER,0x1c78,1);still=not ground
        rd(gs.OBJ,0xd0,16)
        if count:
            rd(gs.OBJ,0x100,4)
            if signed(oldframe)<count:
                if still:rd(OTHER,0x2504,4);wr(gs.OBJ,0x100,int(phase)&MASK)
                else:wr(OTHER,0x2504,0x4079999a)
        base()
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(actual_immutable.items())
    assert tls==list(range(0x28,0x30)) if called else not tls
    fields=[(gs.OBJ,0x100,4),(gs.OBJ,0x104,4),(gs.OBJ,0x108,4),(gs.OBJ,0x120,4),(gs.OBJ,0x118,4),
        (gs.OBJ,0x130,1),(gs.OBJ,0x140,4),(gs.OBJ,0x144,4),(gs.OBJ,0x128,8),(OTHER,0x2504,4)]
    fields += [(OTHER,0x1da0+4*i,4) for i in range(4)]+[(A,4*i,4) for i in range(16)]
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    if kind==14:result[8]-=bias
    vals=[root,seed,kind,t0,t1,flag,flags,count,n2,cached,divisor,action,present,fbits(moving),ground,blocked,initbyte,oldframe,oldalt,item,avflags,avatarflags,oldcolor,rowbyte,itemdiv,oldshake,fbits(phase),statcount,aux,*vecwords,*oldmotion]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,static_descriptors=static,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23498
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-family-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-family-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=str(e)));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="RendererFamilyModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized base renderer flags 0/1/32/33; exact ordinary state branches; no uninitialized virtual calls or particles; FPCR 0")
    (a.out/"renderer-family-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
