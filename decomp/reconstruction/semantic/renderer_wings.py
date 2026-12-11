#!/usr/bin/env python3
"""Bounded initialized animation-vector selection with exact native closures.

The active vectors have disjoint valid 24-element preallocated storage.
Static source vector descriptors are synthetic writable image state, never
claimed as original contents. No allocation or initialization virtual call.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16515872869
INSPECTION=16518245139
ROOTS={
 0xff8180:("WingHatUpdate",0),
 0xffb11c:("JumpHairUpdate",1),
 0x110d218:("NeonWingsUpdate",2),
 0x103d920:("DeathAngelWingsUpdate",3),
 0x110932c:("BlingWingUpdate",3),
 0x1103eb8:("PegasusWingsUpdateInitialized",4),
 0x110a74c:("AquaWingUpdate",5),
 0x109d268:("AtlanteanWingsUpdate",6),
 0x11845f8:("EagleWingsUpdate",6),
 0x11ee464:("VolcanicWingsUpdate",6),
 0x11a9230:("PartydactylWingsUpdate",7),
 0x11b404c:("QuartzWingsUpdate",7),
 0x11bad00:("HeartBreakWingsUpdate",8),
 0x11ae404:("RidingRabbidUpdate",9),
 0x101e254:("FramesWingsUpdateInitialized",10),
 0x101e92c:("FramesWings2UpdateInitialized",11),
 0x103fa90:("ScorpionLordStaffUpdateInitialized",12),
}
STATIC_MAP={0x109d268:(0x1f1a460,0x1f1a478),0x11845f8:(0x1f1bc50,0x1f1bc68),
 0x11ee464:(0x1f1ca50,0x1f1ca68),0x11a9230:(0x1f1c138,0x1f1c150),0x11b404c:(0x1f1c370,0x1f1c340)}
STATIC=tuple(x for p in STATIC_MAP.values() for x in p)
OTHER=0x700100
LINK=0x800100
DST=0x900100
B=0xa00100
DESC=0xb00100
ALT=0xc00100
SOURCES=tuple(0xd00100+i*0x10000 for i in range(4))
span,put,get,fbits=gs.span,gs.put,gs.get,gs.fbits
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    choices=[0,1,7,8,9,16,17,24]
    oldcount=choices[seed%8];n2=[0,1,3,5][seed//2%4]
    counts=[choices[(seed//4+3*i)%8] for i in range(4)]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    action=[0,1,2,4,255,4,2,0][seed//2%8];ground=seed//4%2
    linked=seed//8%2;present=int(seed%7!=0) if kind in (2,3,4,5,7,11,12) else 1
    vx=[0,1,-1,0][seed%4];vy=[0,1,-1,2,0,-2,3,0][seed%8]
    phase=float(seed%9-4)*.25;blocked=seed//3%2;avcode=0xa0 if seed%3 else 0x9f
    wingflag=(seed*37)&65535;offset=(seed*137+3)&MASK;off2=(seed*239+7)&MASK
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK;oldstaff=(oldframe+17)&MASK
    srcwords=[[( (seed+1)*0x1020304+j*0x80001001+(i+1)*0x314159)&MASK for j in range(48)] for i in range(4)]
    dstwords=[((seed+11)*0x4050607+j*0x1020304)&MASK for j in range(48)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    link=bytearray(0x100);put(link,0xa8,linked,1)
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    put(a,0xd0,DST,8);put(a,0xd8,DST+oldcount*8,8);put(a,0xe0,DST+24*8,8)
    put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8);put(a,0xf8,B+24*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
    put(a,0x18,OTHER if present else 0,8);put(b,0x1d38,action,1);put(b,0x1c78,ground,1)
    put(b,0x1c50,fbits(vx));put(b,0x1c54,fbits(vy));put(b,0x2504,fbits(phase))
    put(b,0x24f8,LINK,8);put(b,0x1f21,wingflag,2);put(b,0x1c7e,blocked,1)
    put(b,0x1ccc,avcode);put(b,0x1fdc,oldstaff)
    def desc(i):return struct.pack("<QQQ",SOURCES[i],SOURCES[i]+8*counts[i],SOURCES[i]+24*8)
    offsets={
      0:(0x128,0x140,0x158,0x170),1:(0x128,0x140,0x158,0x170),
      2:(0x148,0x130),3:(0x128,0x140),4:(0x128,0x140),5:(0x160,0x130),
      9:(0x128,0x140,0x158),10:(0x128,),12:(0x128,0x140),
    }
    for i,off in enumerate(offsets.get(kind,())):a[off:off+24]=desc(i)
    if kind==8:put(a,0x130,DESC,8)
    if kind==9:
        for i,off in enumerate((0x188,0x18c,0x190)):put(a,off,counts[i])
    if kind==11:put(a,0x128,offset);put(a,0x12c,off2)
    else:offset=get(a,0x128)
    if kind==12:
        put(a,0x158,ALT,8);put(a,0x160,ALT+oldcount*8,8);put(a,0x168,ALT+24*8,8);put(a,0x170,1,8)
    regions={};expected={};read=set();write=set();static=[];called=False;vecn=oldcount
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def clock():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
        rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def base():
        nonlocal called
        called=True
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4)
        if flags&1:
            rd(gs.OBJ,0x108,4);c=cur(gs.OBJ,0x108)
            if not c:
                rd(gs.OBJ,0xd0,16);c=oldcount if kind==12 else vecn;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def avatar():rd(gs.OBJ,0x18,8);return present
    def grounded():rd(OTHER,0x1c78,1);return ground
    def act():rd(OTHER,0x1d38,1);return action
    def copy(i):
        nonlocal vecn
        destoff=0x158 if kind==12 else 0xd0
        dest=ALT if kind==12 else DST
        if kind in (6,7):
            va=STATIC_MAP[root][i];static.append(rext.static_provenance(image,va))
            source=bias+va;region(source,desc(i)[:16]);rd(source,0,16)
        elif kind==8:rd(gs.OBJ,0x130,8);rd(DESC,i*24,16)
        else:rd(gs.OBJ,offsets[kind][i],16)
        rd(gs.OBJ,destoff,24)
        vecn=counts[i]
        if vecn:rd(SOURCES[i],0,vecn*8)
        for j in range(2*vecn):wr(dest,j*4,srcwords[i][j])
        wr(gs.OBJ,destoff+8,dest+vecn*8,8)
    def recalibrate():
        rd(gs.OBJ,0xd0,16);wr(gs.OBJ,0x108,vecn)
        if vecn:clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x108,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,vecn))
    region(gs.OBJ,a);region(OTHER,b);region(LINK,link)
    region(DST,struct.pack("<48I",*dstwords));region(ALT,struct.pack("<48I",*dstwords))
    for i in range(4):region(SOURCES[i],struct.pack("<48I",*srcwords[i]))
    if kind==8:region(DESC,desc(0)+desc(1))
    if kind in (0,1):
        assert avatar();i=0
        if not grounded():
            rd(OTHER,0x1c54,4)
            if vy<=0:i=2
            else:
                rd(OTHER,0x24f8,8);rd(LINK,0xa8,1)
                i=1 if linked else (3 if kind==1 else 0)
        copy(i);base()
    elif kind==2:
        base()
        if avatar():copy(0 if grounded() else 1)
    elif kind in (3,4):
        if kind==3:base()
        else:rd(gs.OBJ,0x78,8)
        if avatar():
            grounded();act();copy(0 if action==2 else 1);recalibrate()
            if kind==4 and vecn:base()
    elif kind==5:
        base()
        if avatar():
            if grounded():act();i=0
            else:rd(OTHER,0x1c54,4);i=0 if vy==0 else 1
            copy(i)
            if i==0:rd(gs.OBJ,0x18,8);wr(OTHER,0x1f21,1,2)
            recalibrate()
    elif kind in (6,8):
        base();assert avatar()
        if grounded():
            copy(0);clock();rd(gs.OBJ,0xd0,16);rd(gs.OBJ,0x120,4)
            wr(gs.OBJ,0x100,rext.frame(tick,divisor,vecn))
        else:
            copy(1);rd(gs.OBJ,0x18,8);rd(OTHER,0x2504,4);wr(gs.OBJ,0x100,int(phase)&MASK)
    elif kind==7:
        if root==0x11b404c:base()
        if avatar():
            if root==0x11a9230:base();rd(gs.OBJ,0x18,8)
            copy(0 if grounded() else 1);recalibrate()
    elif kind==9:
        assert avatar();wr(gs.OBJ,0x108,0);i=1
        if act()!=4:
            rd(OTHER,0x1c50,4)
            if vx==0:rd(OTHER,0x1c54,4)
            i=2 if vx!=0 or vy!=0 else 0
        copy(i);rd(gs.OBJ,(0x188,0x18c,0x190)[i],4);wr(gs.OBJ,0x108,counts[i]);base()
    elif kind==10:
        rd(gs.OBJ,0x78,8);base();assert avatar();act()
        c=1
        if action!=0:
            off=0xe8 if action==2 else 0x128 if action==4 else 0xd0
            rd(gs.OBJ,off,16);c=n2 if action==2 else counts[0] if action==4 else oldcount
        wr(gs.OBJ,0x108,c)
        if c:clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x108,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
    elif kind==11:
        rd(gs.OBJ,0x78,8);base()
        if avatar():
            rd(gs.OBJ,0xe8,16)
            if n2:
                rd(OTHER,0x1c7e,1)
                if blocked:rd(gs.OBJ,0x12c,4)
                wr(gs.OBJ,0x128,off2 if blocked else 0)
            else:rd(gs.OBJ,0x128,4)
            clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x108,4)
            wr(gs.OBJ,0x100,(rext.frame(tick,divisor,cur(gs.OBJ,0x108))+cur(gs.OBJ,0x128))&MASK)
    else:
        if avatar():
            rd(gs.OBJ,0x170,8);act()
            if action==4:rd(OTHER,0x1ccc,4)
            copy(int(action==4 and avcode==0xa0));rd(gs.OBJ,0x158,16)
            if vecn:
                clock();rd(gs.OBJ,0x158,16);rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x18,8)
                wr(OTHER,0x1fdc,rext.frame(tick,divisor,vecn));base()
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==list(range(0x28,0x30)) if called else not tls
    dest=ALT if kind==12 else DST;destoff=0x158 if kind==12 else 0xd0
    fields=[(gs.OBJ,0x100,4),(gs.OBJ,0x104,4),(gs.OBJ,0x108,4),(gs.OBJ,destoff+8,8),
        (OTHER,0x1f21,2),(gs.OBJ,0x128,4),(OTHER,0x1fdc,4)]+[(dest,i*4,4) for i in range(48)]
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields];result[3]=(result[3]-dest)//8
    vals=[root,seed,kind,t0,t1,flag,flags,oldcount,n2,cached,divisor,action,ground,linked,present,fbits(vx),fbits(vy),fbits(phase),blocked,avcode,wingflag,offset,off2,oldframe,oldalt,oldstaff,*counts]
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
    with (a.out/"renderer-wings-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-wings-v1\n")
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
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="RendererWingsModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; valid disjoint capacity-bounded vector selection; finite FP; no allocation or uninitialized virtual calls; FPCR 0")
    (a.out/"renderer-wings-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
