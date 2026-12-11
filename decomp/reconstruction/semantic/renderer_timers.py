#!/usr/bin/env python3
"""Exact initialized renderer timers, inline clothing and bounded particle-free branches."""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16520293223
INSPECTION=16518245139
ROOTS={
 0xff5a64:("WeirdRenderObjectUpdate",0),
 0x113c624:("HarvestShawlUpdate",1),
 0x105f7c4:("BunnyEarMagnifyingGlassUpdate",2),
 0x1114b90:("PrimordialJadeSpearUpdate",3),
 0x1102d6c:("GregTheOctopusUpdateBeforeParticleTrigger",4),
 0x1088a8c:("STPTheRunawayUpdateInlineClothing",5),
 0x105ffdc:("LilGrowPeepsBlasterUpdateWithoutPulse",6),
}
OTHER=0x700100
A=0x900100
B=0xa00100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4]
    count=[0,1,2,3,4,5,7,8][seed//4%8];n2=[0,1,3,5][seed//2%4]
    cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    action=[0,4,4,2,3,5,6,8][seed//4%8]
    present=1 if kind in (5,6) else int(seed%7!=0)
    ground=seed//2%2;blocked=seed//8%2
    vx=[0.,1.,0.,-1.,0.,2.,0.,0.][seed%8] if kind!=6 else 0.
    code=(0xc4 if kind==2 else 0xdb) if seed%2 else 0xab
    delta=[0,1,100,125,250,500,1000,2000][seed%8]
    timer=[0,1,0xffffffff,0x80000000,0x7fffffff,0xfffffffe,123,0x12345678][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    oldaux=(seed*0x313+1)&MASK
    oldtimer=[0.,1.,125.,250.,500.,-1.,1000.,2000.][seed%8]
    greg=[0.,0.125,0.25,-0.125][seed%4]
    item1=0x2740 if seed%5==0 else 5
    item2=[0x1896,0xd88,4,5][seed%4]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    for off,at,n in ((0xd0,A,count),(0xe8,B,n2)):
        put(a,off,at,8);put(a,off+8,at+n*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor);put(a,0x138,oldaux)
    put(a,0x18,OTHER if present else 0,8);put(b,0x1d38,action,1);put(b,0x1c78,ground,1)
    put(b,0x1c50,fbits(vx));put(b,0x1c3e,blocked,1);put(b,0x1cd0,code)
    put(b,0x2554,timer);put(b,0x2640,timer);put(b,0x1ed8,fbits(oldtimer));put(b,0x1ee8,fbits(greg))
    put(b,0x24f8,0,8);put(b,0x28a6,item1,2);put(b,0x28a8,item2,2)
    offs=(0x2644,0x2648,0x2650,0x1da0,0x1da4,0x1da8,0x1dac,0x1db0,0x1db4)
    old=[get(b,o) for o in offs]
    regions={};expected={};read=set();write=set();actual_immutable={}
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
    def dt():
        singleton();rd(gs.APP,0x1e8,4)
    def constant(va,n):
        blob=image.immutable(va,n);assert blob is not None
        actual_immutable.update({va+i:v for i,v in enumerate(blob)})
        return int.from_bytes(blob,"little")
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108);d=cur(gs.OBJ,0x120)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,d,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,d,n2))
    region(gs.OBJ,a);region(OTHER,b)
    base();rd(gs.OBJ,0x18,8)
    constants=[0,0,0,0]
    if kind in (0,1) and present:
        dt();rd(gs.OBJ,0x18,8);rd(OTHER,0x1c78,1)
        if ground:rd(OTHER,0x1c50,4)
        moving=not ground or vx!=0
        off=0x2554 if kind==0 else 0x2640
        rd(OTHER,off,4)
        reset=bool(timer&0x80000000) if moving else 0<timer<0x80000000
        if reset:
            if kind==1:
                wr(OTHER,off,0,8);wr(OTHER,off+8,0);clock()
                rd(gs.OBJ,0x18,8);rd(OTHER,off,4);wr(OTHER,0x2650,tick)
            else:wr(OTHER,off,0)
        wr(OTHER,off,((0 if reset else timer)+(delta if moving else -delta))&MASK)
    elif kind in (2,3) and present:
        rd(OTHER,0x1d38,1)
        if action==4:rd(OTHER,0x1cd0,4)
        if action==4 and code==(0xc4 if kind==2 else 0xdb):
            clock();rd(gs.OBJ,0x18,8);wr(gs.OBJ,0x138,((tick*0x51eb851f)>>37)&1);wr(OTHER,0x1ed8,0x43fa0000)
        else:
            dt();rd(gs.OBJ,0x18,8);rd(OTHER,0x1ed8,4)
            val=fval(fbits(oldtimer-fval(fbits(float(delta)))))
            wr(OTHER,0x1ed8,fbits(val) if val>0 else 0)
    elif kind==4 and present:
        rd(OTHER,0x1d38,1)
        if action==4:
            rd(OTHER,0x1c3e,1)
            if not blocked:
                rd(OTHER,0x1ee8,4);assert greg<=0.25
                dt();constants[0]=constant(0x17e8fc4,4)
                rd(gs.OBJ,0x18,8)
                wr(OTHER,0x1ee8,fbits(greg+fval(fbits(fval(fbits(float(delta)))/fval(constants[0])))))
    elif kind==5:
        rd(OTHER,0x1c3e,1)
        if not blocked:
            rd(OTHER,0x1d38,1);assert action!=9
            rd(OTHER,0x24f8,8);rd(OTHER,0x28a6,2)
            if item1!=0x2740:
                rd(OTHER,0x28a8,2);rd(gs.OBJ,0x18,8)
                if item2 in (0x1896,0xd88):
                    wr(OTHER,0x1da8,0);wr(OTHER,0x1da0,0)
                else:
                    value=constant(0x1814120,16)
                    constants=[(value>>(32*i))&MASK for i in range(4)]
                    wr(OTHER,0x1da0,value,16)
    elif kind==6:
        rd(OTHER,0x1c3e,1)
        if not blocked:
            rd(OTHER,0x1c78,1);rd(OTHER,0x1d38,1)
            if ground:
                rd(OTHER,0x1c50,4);constants[0]=constant(0x17e4b14,4)
                assert math.isfinite(fval(constants[0])) and abs(vx)<=fval(constants[0])
            if action<=5 and action!=3:
                wr(OTHER,0x1db4,0xc28c0000)
                if action==4:
                    constants[1]=constant(0x18001d0,4);wr(OTHER,0x1db0,0xc2b40000);wr(OTHER,0x1db4,constants[1])
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(actual_immutable.items())
    assert tls==list(range(0x28,0x30))
    fields=[(gs.OBJ,0x100),(gs.OBJ,0x104),(gs.OBJ,0x108),(gs.OBJ,0x138),(OTHER,0x2554),(OTHER,0x2640),(OTHER,0x1ed8),(OTHER,0x1ee8)]+[(OTHER,o) for o in offs]
    result=[get(bytes(u.mem_read(at+off,4)),0,4) for at,off in fields]
    vals=[root,seed,kind,t0,t1,flag,flags,count,n2,cached,divisor,action,present,ground,blocked,fbits(vx),code,delta,timer,oldframe,oldalt,oldaux,fbits(oldtimer),fbits(greg),item1,item2,*old,*constants]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,
        immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23559
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-timers-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-timers-v1\n")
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
            accepted.append(dict(**r,model="RendererTimersModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; inline clothing only, no sleeping action; bounded finite timers, Greg before particle trigger, blaster zero horizontal velocity and no pulse tail; FPCR 0")
    (a.out/"renderer-timers-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
