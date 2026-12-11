#!/usr/bin/env python3
"""Exact local trigonometric callers conditional on explicitly supplied math returns.
Original imported library code is not available. Only exact scalar argument,
PLT identity, return site and synthetic Q0 response are modeled at the boundary.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16534313824
INSPECTION=16518245139
ROOTS={0xff4e1c:("SinGamePulseByMSWithShiftConditional",0),0x10130e4:("StateCapeUpdateConditional",1),
       0xfcf720:("CalculateTransformConditional",2),0x111c8b4:("TurtleBlimpUpdateConditional",3)}
OTHER=0x700100
A=0x900100
B=0xa00100
POS=0xb00100
SCALE=0xc00100
OUT=0xd00100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def dbits(v):return struct.unpack("<Q",struct.pack("<d",v))[0]
def dval(v):return struct.unpack("<d",struct.pack("<Q",v))[0]
def f(v):return fval(fbits(v))
def s32(v):return v if v<0x80000000 else v-(1<<32)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed//2%4];cached=[0,1,3,4][seed//2%4]
    divisor=[2,3,17,100,200,333,1000,7][seed%8]
    frame=(seed*0x1020304+0x1234)&MASK;alt=(frame+7)&MASK
    present=int(seed%7!=0) if kind==3 else 1;action=[0,2,4,255][seed%4]
    shift=[0,1,13,0xffffffff,0x80000000,100,0x7fffffff,0xfffffff0][seed%8]
    period=[1,2,7,100,333,65535,0x7fffffff,512][seed%8]
    angle=fbits([0.,-0.,15.,-30.,90.,180.,-45.,270.][seed%8])
    def constant(va,n):
        blob=image.immutable(va,n);assert blob is not None;return int.from_bytes(blob,"little")
    c1=constant(0x17e1588,4);c2=constant(0x17e158c,4);pi=constant(0x17e3d40,8);denom=constant(0x17e8fc4,4)
    assert math.isfinite(dval(pi)) and fval(c2)!=0 and fval(denom)>0
    # Explicit bounded responses; not claims about sin/cos for these arguments.
    sr=dbits([-1.,-.75,-.5,-0.,0.,.25,.5,1.][seed%8])
    ss=fbits([0.,-0.,.25,-.5,.75,-1.,.5,1.][seed%8]);cc=fbits([1.,1.,-.75,.5,-.25,0.,.5,-1.][seed%8])
    if kind==3:ss=fbits(0.);cc=fbits(1.)
    sx,sy=[fbits(v) for v in ((seed%7-3)*.5,(seed%5-2)*.25)]
    px,py=[fbits(v) for v in ((seed%9-4)*1.25,(seed%11-5)*.5)]
    dx,dy=[fbits(v) for v in ((seed%5-2)*.125,(seed%7-3)*.25)]
    mx,my=[fbits(v) for v in ((seed%4-1)*.5,(seed%6-2)*.25)]
    delta=[0,1,100,125,250,500,1000,0xffffff9c][seed%8]
    timer=fbits([0.,.125,.25,.5,1.,2.5,2.75,-.25][seed%8])
    old=[(0x12345678+i*0x1010101+seed*313)&MASK for i in range(9)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,frame);put(a,0x104,alt);put(a,0x18,OTHER if present else 0,8)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(b,0x1d38,action,1);put(b,0x2868,shift);put(b,0x1ee0,timer)
    put(a,0x80,mx);put(a,0x84,my);put(b,0x1c68,px);put(b,0x1c6c,py);put(b,0x1c48,dx);put(b,0x1c4c,dy)
    for i,w in enumerate(old):put(a,0x54+4*i,w)
    regions={};expected={};read=set();write=set();imm={};calls=[]
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def literal(va,v,n):imm.update({va+i:b for i,b in enumerate(v.to_bytes(n,"little"))})
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def pulse(p):
        assert image.file_bytes(0xa6d268,8)==struct.pack('<II',0xb941d400,0xd65f03c0)
        singleton();rd(gs.APP,0x1d4,4);literal(0x17e3d40,pi,8)
        phase=f(f(float(((t1+shift)&MASK)%p))/f(float(p)))
        v=float(phase)*dval(pi);arg=dbits(v+v)
        calls.append((0xff4e1c,0xff4e64,0x95e730,64,arg,sr));return f(dval(sr))
    def transform(dst,off,angle,sx,sy,px,py):
        literal(0x17e1588,c1,4);literal(0x17e158c,c2,4)
        rad=fbits(f(f(fval(angle)*fval(c1))/fval(c2)))
        for site,plt,response in [(0xfcf75c,0x9a2050,cc),(0xfcf770,0x969100,ss),(0xfcf788,0x969100,ss),(0xfcf79c,0x9a2050,cc)]:
            calls.append((0xfcf720,site,plt,32,rad,response))
        s,c=fval(ss),fval(cc)
        matrix=[fbits(c*fval(sx)),fbits(-(s*fval(sy))),0,fbits(s*fval(sx)),fbits(c*fval(sy)),0,px,py,0x3f800000]
        for i,v in enumerate(matrix):wr(dst,off+4*i,v)
    region(gs.OBJ,a);region(OTHER,b);region(POS,struct.pack("<II",px,py));region(SCALE,struct.pack("<II",sx,sy));region(OUT,struct.pack("<9I",*old))
    args=[gs.OBJ];qargs={};pulse_result=0
    if kind==0:args=[period,shift];pulse_result=fbits(pulse(period))
    elif kind==1:
        base();rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1)
        n=2 if action==2 else count
        if action!=2:rd(gs.OBJ,0xd0,16)
        if n:
            rd(gs.OBJ,0x120,4);rd(OTHER,0x2868,4);v=pulse(divisor*n-1)
            rd(gs.OBJ,0x108,4);i=int(f(f(f(v*.5)+.5)*f(float(n))))&MASK
            wr(gs.OBJ,0x100,i)
            if i==cur(gs.OBJ,0x108):wr(gs.OBJ,0x100,(i-1)&MASK)
    elif kind==2:
        args=[POS,SCALE,0,0,0,0,0,0,OUT];qargs={0:angle};rd(POS,0,8);rd(SCALE,0,8)
        transform(OUT,0,angle,sx,sy,px,py)
    else:
        base();rd(gs.OBJ,0x18,8)
        if present:
            rd(gs.OBJ,0x80,8);rd(OTHER,0x1c68,8);rd(OTHER,0x1c48,8)
            p=fbits(f(f(fval(mx)*fval(px))+fval(dx)));q=fbits(f(f(fval(my)*fval(py))+fval(dy)))
            transform(gs.OBJ,0x54,0,fbits(1.),fbits(1.),p,q)
            singleton();rd(gs.OBJ,0x18,8);rd(gs.APP,0x1e8,4);rd(OTHER,0x1ee0,4);literal(0x17e8fc4,denom,4)
            t=f(fval(timer)+f(f(float(s32(delta)))/fval(denom)));wr(OTHER,0x1ee0,0 if t>2.5 else fbits(t))
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs=qargs,math_calls=calls)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items())
    assert tls==(list(range(0x28,0x30)) if kind in (1,3) else [])
    if kind==0:assert u.reg_read(ac.UC_ARM64_REG_Q0)&MASK==pulse_result
    ev=proof["math_import_events"]
    assert len(ev)==len(calls)
    arg64=next((e["argument"] for e in ev if e["width"]==64),0)
    arg32=next((e["argument"] for e in ev if e["width"]==32),0)
    actual=bytes(u.mem_read(gs.OBJ,len(a)))
    result=[get(actual,o) for o in (0x100,0x104,0x108)]+[pulse_result,arg64,arg32]
    result+=list(struct.unpack("<9I",bytes(u.mem_read(OUT if kind==2 else gs.OBJ+0x54,36))))
    result.append(get(bytes(u.mem_read(OTHER+0x1ee0,4)),0))
    vals=[root,seed,kind,tick,flags,count,n2,cached,frame,alt,divisor,present,action,shift,period,angle,c1,c2,pi,sr,ss,cc,sx,sy,px,py,dx,dy,mx,my,delta,timer,denom,*old,t1]
    assert len(vals)==43
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23625
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-math-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-math-v1\n")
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
            accepted.append(dict(**r,model="RendererMathModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderers, finite bounded arithmetic, explicit exact sin/cosf/sinf import argument and response contracts, no external libm execution, FPCR 0")
    (a.out/"renderer-math-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
