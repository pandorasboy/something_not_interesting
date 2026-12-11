#!/usr/bin/env python3
"""Initialized MysticalBow active pre-emission update with exact concrete RTTI.
Local original bodies only; finite unrotated hand/arrow geometry, positive
retained reference count and no terminal release, no sitting or emission.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import mystical_state as ms
import renderer_extended as rext
CASES=32
CATALOG=16542290214
INSPECTION=16535955940
ROOTS={0x117d59c:("CalculateHandPosUnseated",0),0x117d430:("CalculateArrowSpotUnseated",1),
       0x117bc9c:("UpdatePunchArmsPreTrigger",2),0x117bfcc:("AddArrowParticlePreEmission",3),0x117bc70:("UpdateActivePreEmission",4)}
OTHER=0x700100
LOGIC=0x800100
WORLD=0x900100
OUT=0xa00100
POINT=0xb00100
A=0xc00100
B=0xd00100
BUCKET=0xe00100
HEAD=0xf00100
N0=0x1000100
N1=0x1100100
CTRL=0x1200100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def f(v):return fval(fbits(v))
def s32(v):return v if v<0x80000000 else v-(1<<32)

def execute(image,root,raw,seed,args,regions,read,write,imm,plts,cast_count):
    """Fixed, independently resolved local edge set for this exact family."""
    bias=0x40000000+((seed&1)<<32);text,symbols=mc.IMAGE_SYMBOLS
    closure={};slots={};bindings={}
    def body(va):
        if va==root:return
        n,=set(n for n,_ in symbols[va]);assert 4<=n<=4096 and n%4==0 and va+n<=mc.NEXT_START.get(va,va+n)
        assert text[3]<=va<va+n<=text[3]+text[5]
        blob=image.file_bytes(va,n);assert blob is not None
        closure[va]=blob
    for plt,target in sorted(plts.items()):
        rec=mc.STUBS[plt];assert rec["kind"]=="defined_plt" and rec["target_va"]==target
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        slots[rec["slot_va"]]=target;bindings[plt]=rec;body(target)
    if cast_count:
        body(0x1778ccc)
        assert hashlib.sha256(closure[0x1778ccc]).hexdigest()==ms.SI_SHA
        assert hashlib.sha256(closure[0x1776dd0]).hexdigest()==ms.CAST_SHA
        assert hashlib.sha256(closure[0x117d6bc]).hexdigest()==ms.GET_SHA
    # Literal reads are actual immutable original image bytes.
    extra={}
    for at,v in sorted(imm.items()):
        assert image.immutable(at,1)==bytes([v]);extra[bias+at]=bytes([v])
    if root==0x117bc70:
        # The wrapper executes the union of both verified child closures
        # and its generic renderer update; only these exact bindings fit.
        permitted={0x997aa0:0xff092c,0x97eec0:0x117bc9c,0x99f0d0:0x117bfcc,
            0x948a40:0xb2cf54,0x99a400:0xa6b5c8,0x965e10:0xa6d470,
            0x9525b0:0x117d6bc,0x99b970:0x1776dd0,0x9a1d60:0xdedb3c,
            0x957f40:0xb2cfa8,0x99d4c0:0xa55e6c,0x966850:0xbe8824,
            0x9252e0:0xb330cc,0x9725f0:0x117d430,0x934a40:0x117d59c,
            0x93d4c0:0xa046c4,0x97c710:0x10e3d10}
        assert all(permitted.get(k)==v for k,v in plts.items())
        assert set(closure)==set(plts)|set(plts.values())|{0x1778ccc}
        assert len(closure)<=35
    else:assert len(closure)<=32
    u,trace,fpsr,reads,writes,immutable,tls,slot_reads=mc.execute(root,raw,seed,args,regions,read,read,write,write,extra,closure,slots,qargs={})
    assert immutable==sorted(imm.items()) and tls==list(range(0x28,0x30))
    bodies={root:raw,**closure}
    code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
    assert len(code)==sum(len(b)//4 for b in bodies.values())
    assert trace[0]==root and set(bodies)<=set(trace)
    links=[mc.STOP];casts=0
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            assert owner in bindings and pc==owner+12 and nxt==bindings[owner]["target_va"]
        elif w&0xfffffc1f==0xd63f0000:
            assert owner==0x1776dd0 and pc==0x1776e44 and nxt==0x1778ccc
            links.append(pc+bias+4);casts+=1
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and casts==cast_count
    return u,dict(trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=immutable,tls=tls,slot_reads=slot_reads,
        cast_count=casts,bindings=[bindings[v] for v in sorted(bindings)],
        closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())])

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed//2%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    frame=(seed*0x1020304+0x1234)&MASK;alt=(frame+7)&MASK
    flip=seed%2
    px,py=[f((seed%9-4)*1.25),f((seed%11-5)*.5)]
    sx,sy=[f((seed%5+1)*.5),f((seed%7+1)*.25)]
    ox,oy=[f((seed%7-3)*.5),f((seed%5-2)*.25)]
    hx=f(px+f((-7.*(-1 if flip else 1))*sx));hy=f(py+f(-12.*sy))
    dx,dy=[(0,0),(3,4),(-3,4),(5,-12),(0,-7),(8,15),(-6,-8),(1.5,2)][seed%8]
    tx,ty=f(hx+dx),f(hy+dy)
    def constant(va):
        v=image.immutable(va,4);assert v is not None;return get(v,0)
    limit=constant(0x17e4b0c);denom=constant(0x17e8fc4);rate=constant(0x180016c);degree=constant(0x17e158c)
    assert fval(limit)>0 and fval(denom)>0 and fval(rate)>0 and fval(degree)>0
    punch=f(fval(limit)*[0.,.125,.25,.5,.75,.875,.9375,.0625][seed%8])
    arrow=[0.,.03125,.0625,.09375,.125,.15625,.1875,.21875][seed%8]
    angle=[-15.,15.,-45.,45.,-90.,90.,-120.,120.][seed%8]
    assert abs(angle)<fval(degree)
    delta=[0,1,10,16,33,100,125,250][seed%8];speed=[0.,.125,.25,.5,1.,2.,3.,8.][seed%8]
    armangle=[-8.,8.,-25.,25.,-40.,40.,-70.,70.][seed%8]
    oldout=[(0xa55a1234+seed)&MASK,(0x11223344+seed)&MASK]
    ob=bytearray((i*13+seed*17)&255 for i in range(0x400));av=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);logic=bytearray(0x100);world=bytearray(0x200)
    put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta);put(app,0xa08,LOGIC,8)
    put(logic,0xf8,WORLD,8);put(ob,0x18,OTHER,8);put(ob,0x78,0x12340000,8);put(ob,0x114,flags);put(ob,0x108,cached);put(ob,0x120,divisor)
    put(ob,0x100,frame);put(ob,0x104,alt);put(ob,0xd0,A,8);put(ob,0xd8,A+count*8,8);put(ob,0xe8,B,8);put(ob,0xf0,B+n2*8,8)
    for off,v in ((0x1c48,px),(0x1c4c,py),(0x223c,sx),(0x2240,sy),(0x1dec,tx),(0x1df0,ty),(0x1edc,punch),(0x1ed8,arrow),(0x1db4,angle),(0x1db0,armangle),(0x1e18,speed)):put(av,off,fbits(v))
    put(av,0x1c7e,flip,1);put(av,0x1e11,0,1);put(av,0x1d38,4,1);put(av,0x1ccc,0x6f);put(av,0x1c3c,0);put(av,0x1c40,0);put(av,0x1c44,0)
    regions={};expected={};read=set();write=set();imm={};plts={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,o,n):read.update(span(at+o,n))
    def wr(at,o,v,n=4):put(expected[at],o,v,n);write.update(span(at+o,n))
    def cur(at,o,n=4):return get(expected[at],o,n)
    def literal(at,v):imm.update({at+i:b for i,b in enumerate(v.to_bytes(4,"little"))})
    def call(plt,va):
        assert plt not in plts or plts[plt]==va;plts[plt]=va
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():
        singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
        call(0x948a40,0xb2cf54);call(0x99a400,0xa6b5c8);call(0x965e10,0xa6d470)
    def base():
        call(0x997aa0,0xff092c);rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def hand(ox,oy):
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1c48,8);rd(OTHER,0x223c,8);rd(OTHER,0x1c7e,1);rd(OTHER,0x1e11,1);rd(OTHER,0x1db4,4)
        call(0x97c710,0x10e3d10)
        return f(px+f(f(-7.*(-1 if flip else 1)+ox)*sx)),f(py+f(f(-12.+oy)*sy))
    def spot():
        call(0x934a40,0x117d59c);call(0x93d4c0,0xa046c4)
        h=hand(0.,0.);rd(OTHER,0x1dec,8)
        x,y=f(tx-h[0]),f(ty-h[1]);l=f(math.sqrt(f(f(x*x)+f(y*y))))
        if l:x,y=f(x/l),f(y/l)
        return f(h[0]+f(x*16.)),f(h[1]+f(y*16.))
    meta=ms.receiver_proof(image)
    strong=[1,2,7,17,127,0x7fff,0x10000,0x7ffffffe][seed%8]
    weak=1+(seed*3)%13;cb=CTRL if seed//8!=3 else 0;state=CTRL+16
    key=[0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe][seed%8];buckets=[1,2,4,8][seed//2%4]
    other=(key+buckets)&MASK;which=seed%2
    def hashed(k):return (k if k<0x80000000 else k-(1<<32))%(1<<64)%buckets
    put(ob,0x24,key)
    if kind>=2:
        base_ti=bias+ms.BASE_TI;dst=bias+ms.STATE_TI
        data=bytearray(image.file_bytes(ms.STATE_VT,ms.STATE_TI+24-ms.STATE_VT));put(data,8,dst,8)
        for i,s in enumerate(meta["state_slots"]):put(data,16+i*8,bias+s["target_va"],8)
        data[ms.STATE_TI-ms.STATE_VT:ms.STATE_TI-ms.STATE_VT+24]=struct.pack("<3Q",bias+ms.SI_VT+16,bias+meta["state"]["type_name_va"],base_ti)
        region(bias+ms.STATE_VT,data);region(base_ti,struct.pack("<2Q",bias+ms.BASE_VT+16,bias+meta["base"]["type_name_va"]))
        region(bias+meta["si_dispatch"]["slot_va"],(bias+0x1778ccc).to_bytes(8,"little"))
        region(bias+ms.BASE_GOT,base_ti.to_bytes(8,"little"));region(bias+ms.STATE_GOT,dst.to_bytes(8,"little"))
        c=bytearray((i*13+seed*17)&255 for i in range(0x68));put(c,0,bias+ms.CONTROL_VT+16,8);put(c,8,strong);put(c,12,weak);put(c,16,bias+ms.STATE_VT+16,8);region(CTRL,c)
        put(av,0x28b8,BUCKET,8);put(av,0x28c0,buckets,8)
        slots=bytearray(8*buckets);put(slots,8*hashed(key),HEAD,8);region(BUCKET,slots);region(HEAD,N0.to_bytes(8,"little"))
        for i,(at,k) in enumerate(zip((N0,N1),[other,key] if which else [key,other])):
            node=bytearray(32);put(node,0,N1 if i==0 else 0,8);put(node,8,k);put(node,16,state,8);put(node,24,cb,8);region(at,node)
        if cb:region(bias+ms.PTHREAD_GOT,((bias+0x25000000) if seed&2 else 0).to_bytes(8,"little"))
    def retain_release():
        rd(gs.OBJ,0x18,8);rd(gs.OBJ,0x24,4);rd(OTHER,0x28b8,16);rd(BUCKET,8*hashed(key),8);rd(HEAD,0,8);rd(N0,8,4)
        if which:rd(N0,0,8);rd(N1,8,4)
        rd(N1 if which else N0,16,16)
        rd(bias+ms.BASE_GOT,0,8);rd(bias+ms.STATE_GOT,0,8);rd(CTRL,16,8);rd(bias+ms.STATE_VT,0,16);rd(bias+ms.STATE_TI,0,16);rd(bias+meta["si_dispatch"]["slot_va"],0,8)
        if cb:rd(bias+ms.PTHREAD_GOT,0,8);rd(CTRL,8,4);wr(CTRL,8,strong)
        call(0x9525b0,0x117d6bc);call(0x99b970,0x1776dd0)
        rd(OTHER,0x1c3c,4);rd(OTHER,0x1d38,1);rd(OTHER,0x1ccc,4);rd(OTHER,0x1c44,4);rd(OTHER,0x1c40,4);call(0x9a1d60,0xdedb3c)
    def punch_path():
        retain_release();rd(OTHER,0x1edc,4);literal(0x17e4b0c,limit)
        singleton();call(0x957f40,0xb2cfa8);rd(gs.APP,0x1e8,4);literal(0x17e8fc4,denom)
        wr(OTHER,0x1edc,fbits(f(punch+f(f(float(s32(delta)))/fval(denom)))))
        rd(OTHER,0x1e18,4);rd(OTHER,0x1db0,4);literal(0x180016c,rate);literal(0x17e158c,degree)
        call(0x99d4c0,0xa55e6c)
        step=min(abs(armangle),f(speed*fval(rate)));wr(OTHER,0x1db0,fbits(f(armangle+(step if armangle<0 else -step))))
    def arrow_path():
        singleton();rd(gs.APP,0xa08,8);rd(LOGIC,0xf8,8);call(0x966850,0xbe8824);call(0x9252e0,0xb330cc)
        retain_release();call(0x9725f0,0x117d430);spot();rd(OTHER,0x1ed8,4)
        singleton();call(0x957f40,0xb2cfa8);rd(gs.APP,0x1e8,4);literal(0x17e8fc4,denom)
        wr(OTHER,0x1ed8,fbits(f(arrow+f(f(float(s32(delta)))/fval(denom)))))
    region(gs.OBJ,ob);region(OTHER,av);region(LOGIC,logic);region(WORLD,world);region(OUT,struct.pack("<2I",*oldout));region(POINT,struct.pack("<2f",ox,oy))
    args=[gs.OBJ];casts=0
    if kind==0:
        rd(POINT,0,8);h=hand(ox,oy);args=[gs.OBJ,POINT,0,0,0,0,0,0,OUT]
        for i,v in enumerate(h):wr(OUT,4*i,fbits(v))
    elif kind==1:
        h=spot();rd(OUT,0,8);args=[gs.OBJ,0,0,0,0,0,0,0,OUT]
        for i,v in enumerate(h):wr(OUT,4*i,fbits(v))
    else:
        if kind==4:base();call(0x97eec0,0x117bc9c);call(0x99f0d0,0x117bfcc)
        if kind in (2,4):punch_path();casts+=1
        if kind in (3,4):arrow_path();casts+=1
    u,e=execute(image,root,raw,seed,args,regions,read,write,imm,plts,casts)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    a=bytes(u.mem_read(gs.OBJ,len(ob)));b=bytes(u.mem_read(OTHER,len(av)))
    result=[get(a,o) for o in (0x100,0x104,0x108)]+[get(b,o) for o in (0x1edc,0x1ed8,0x1db4)]+[get(b,0x1e18),*struct.unpack("<2I",bytes(u.mem_read(OUT,8))),e["cast_count"],get(b,0x1db0),get(bytes(u.mem_read(CTRL+8,4)),0) if kind>=2 else strong]
    vals=[root,seed,kind,tick,flags,count,n2,cached,frame,alt,divisor,flip,*map(fbits,(px,py,sx,sy,ox,oy,tx,ty,punch,arrow,angle)),delta,denom,rate,fbits(speed),*oldout,fbits(armangle),strong]
    assert len(vals)==31
    return vals+result,dict(seed=seed,bias=bias,metadata=meta,inputs=vals,result=result,**e)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23651
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-ownership-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"mystical-update-fixtures.txt").open("w") as f:
        f.write("gt403-mystical-update-v1\n")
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
            accepted.append(dict(**r,model="MysticalUpdateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized concrete state; unseated finite geometry; active punch/arrow before trigger, existing-key nonterminal retain and release, no allocation, emission, or external imports")
    (a.out/"mystical-update-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
