#!/usr/bin/env python3
"""Initialized action-dependent renderer updates and pre-trigger timers.

Exact local clock closures and immutable coefficients, with ordinary finite
FP and disjoint initialized state. Musical instrument idle cases stop below
the new dance trigger threshold; no execution of that unmodeled tail.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16515872869
INSPECTION=16518245139
ROOTS={
 0xfec2f0:("MightyTigerUpdate",0),
 0x1025b28:("HatWithPunchAnimationUpdateInitialized",1),
 0x107a514:("BackMountedWaterCannonUpdate",2),
 0x11674dc:("CaldronCannonUpdate",3),
 0x11f31c0:("PineappleWingsUpdate",4),
 0x102f578:("TrumpetUpdateBeforeDanceTrigger",5),
 0x106f188:("PanFluteUpdateBeforeDanceTrigger",6),
}
OTHER=0x700100
A=0x900100
B=0xa00100
C=0xb00100
D=0xc00100
STATIC=(0x1f1caf8,0x1f1cb10,0x1f1cb28)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4]
    count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed//2%4];n3=[0,1,3,7][seed%4];n4=[0,1,4,8][seed//4%4]
    cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    action=[0,1,2,4,255,8,0,4][seed//4%8]
    present=int(seed%7!=0) if kind in (0,2,3,5,6) else 1
    ground=seed//2%2;linked=seed//4%2;blocked=seed//8%2
    vx=[0.,0.,1.,-1.,0.,2.,0.,0.][seed%8]
    vy=[0.,1.,0.,0.,0.,-2.,0.,0.][seed%8]
    phase=float(seed%9-4)*.25;phase_flag=seed%3
    avcode=(seed*7)&MASK;wantcode=avcode if seed%2 else (avcode+1)&MASK
    actiontick=(seed*0x1020408)&MASK
    delta=[0,1,100,125,250,500,1000,2000][seed%8]
    charge=float(seed%13-6)*.125
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    oldaux=(seed*0x313+1)&MASK;oldbyte=(seed*11)&255
    stamps=[(tick-[0,1,4999,5000][seed%4])&MASK,(seed*131+1)&MASK,(seed*191+2)&MASK]
    dance=(seed*17)&255
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    for off,at,n in ((0xd0,A,count),(0xe8,B,n2),(0x128,C,n3),(0x140,D,n4)):
        put(a,off,at,8);put(a,off+8,at+n*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
    if kind==1:put(a,0x12c,wantcode);put(a,0x130,oldaux);put(a,0x134,oldbyte,1)
    else:oldaux=get(a,0x130);oldbyte=get(a,0x134,1)
    put(a,0x18,OTHER if present else 0,8);put(b,0x1d38,action,1);put(b,0x1c78,ground,1)
    put(b,0x1c50,fbits(vx));put(b,0x1c54,fbits(vy));put(b,0x2504,fbits(phase));put(b,0x2508,phase_flag,1)
    put(b,0x1ccc,avcode);put(b,0x2660,actiontick);put(b,0x1ee4,fbits(charge))
    put(b,0x24f8,0x12345000 if linked else 0,8);put(b,0x1e11,blocked,1);put(b,0x1f20,dance,1)
    for off,v in zip((0x1f1c,0x1f10,0x1f14),stamps):put(b,off,v)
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
    def avatar():rd(gs.OBJ,0x18,8);return present
    def act():rd(OTHER,0x1d38,1);return action
    def timeframe(n,off):
        clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,off,4)
        wr(gs.OBJ,0x100,rext.frame(tick,divisor,n))
    def ptr(va):
        rec=rext.static_provenance(image,va);rec["classification"]="writable_image_address_only";static.append(rec)
        wr(gs.OBJ,0x130,bias+va,8)
    region(gs.OBJ,a);region(OTHER,b)
    aux=0
    if kind==0:
        base()
        if avatar():
            rd(OTHER,0x1c50,4);act();rd(OTHER,0x1c78,1)
            if vx!=0 and action!=4:timeframe(cur(gs.OBJ,0x108),0x108)
            else:wr(gs.OBJ,0x100,2 if action==4 else 0)
            c=n4 if action==4 else n3
            rd(gs.OBJ,0x140 if action==4 else 0x128,16);wr(gs.OBJ,0x108,c)
            if not ground and c>1:wr(gs.OBJ,0x100,1)
            elif action!=4 and vx==0:wr(gs.OBJ,0x100,0)
            else:timeframe(c,0x108)
    elif kind==1:
        rd(gs.OBJ,0x78,8);base();assert avatar()
        alt=0
        if act()==4:
            rd(OTHER,0x1ccc,4);rd(gs.OBJ,0x12c,4);alt=int(avcode==wantcode)
        wr(gs.OBJ,0x134,alt,1);c=n2 if alt else count
        rd(gs.OBJ,0xe8 if alt else 0xd0,16);wr(gs.OBJ,0x130,c)
        timeframe(c,0x130)
    elif kind==2:
        if avatar():
            clock();rd(gs.OBJ,0x18,8);wr(gs.OBJ,0x100,((tick*0x51eb851f)>>38)&3)
            if act()==4:clock();wr(gs.OBJ,0x100,((tick*0x51eb851f)>>36)&4)
            base()
    elif kind==3:
        if avatar():
            if act()==4:
                rd(OTHER,0x2660,4);rd(gs.OBJ,0x120,4)
                wr(gs.OBJ,0x100,4&~((actiontick//divisor if divisor else 0)<<2))
            else:
                clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x18,8);act()
                wr(gs.OBJ,0x100,(tick//divisor if divisor else 0)&3)
                if action:wr(OTHER,0x1ee4,0)
                else:
                    singleton();rd(gs.APP,0x1e8,4);rd(gs.OBJ,0x18,8);rd(OTHER,0x1ee4,4)
                    aux=constant(0x17e8fc4,4);assert math.isfinite(fval(aux)) and fval(aux)>0
                    v=fval(fbits(delta/fval(aux)));wr(OTHER,0x1ee4,fbits(charge+v))
            base()
    elif kind==4:
        assert avatar()
        if act()==2:
            ptr(STATIC[2]);wr(gs.OBJ,0x120,100);base()
            rd(gs.OBJ,0x18,8);rd(OTHER,0x2504,4);v=int(phase)&MASK;wr(gs.OBJ,0x100,v)
            if v==0:rd(OTHER,0x2508,1)
            if v==0 and phase_flag==1:wr(gs.OBJ,0x100,1)
        else:
            rd(OTHER,0x1c50,4);aux=constant(0x17f409c,4);assert math.isfinite(fval(aux))
            moving=abs(vx)>fval(aux);ptr(STATIC[int(moving)]);wr(gs.OBJ,0x120,100 if moving else 400);base()
    else:
        base()
        if avatar():
            if kind==6:rd(OTHER,0x24f8,8)
            if kind==5 or linked:
                moving=bool(act())
                if not moving:rd(OTHER,0x1c50,4);moving=vx!=0
                if not moving:rd(OTHER,0x1c54,4);moving=vy!=0
                if not moving:rd(OTHER,0x1c78,1);moving=not ground
                if not moving:rd(OTHER,0x1e11,1);moving=bool(blocked)
                if moving:
                    clock();wr(OTHER,0x1f1c,tick);rd(gs.OBJ,0x18,8);wr(OTHER,0x1f10,0)
                    clock();rd(gs.OBJ,0x18,8);wr(OTHER,0x1f14,tick);act()
                    if action!=8:wr(OTHER,0x1f20,0,1)
                else:
                    clock();rd(OTHER,0x1f1c,4);assert ((tick-stamps[0])&MASK)<=5000
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(actual_immutable.items())
    assert tls==list(range(0x28,0x30)) if called else not tls
    fields=[(gs.OBJ,0x100,4),(gs.OBJ,0x104,4),(gs.OBJ,0x108,4),(gs.OBJ,0x120,4),
        (gs.OBJ,0x130,4),(gs.OBJ,0x134,1),(OTHER,0x1ee4,4),(OTHER,0x1f1c,4),(OTHER,0x1f10,4),(OTHER,0x1f14,4),(OTHER,0x1f20,1)]
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    if kind==4:
        ptrval=get(bytes(u.mem_read(gs.OBJ+0x130,8)),0,8)-bias;result[4]=ptrval;result[5]=0
    vals=[root,seed,kind,t0,t1,flag,flags,count,n2,n3,n4,cached,divisor,action,present,ground,linked,blocked,fbits(vx),fbits(vy),fbits(phase),phase_flag,
        avcode,wantcode,actiontick,delta,fbits(charge),oldframe,oldalt,oldaux,oldbyte,*stamps,dance,aux]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,pointer_addresses=static,inputs=vals,result=result,**proof)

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
    with (a.out/"renderer-actions-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-actions-v1\n")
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
            accepted.append(dict(**r,model="RendererActionsModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; bounded action frame states, finite FP and pre-trigger idle timer; no new dance tail; FPCR 0")
    (a.out/"renderer-actions-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
