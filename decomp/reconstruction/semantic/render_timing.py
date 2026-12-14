#!/usr/bin/env python3
"""Named renderer scale and glow timing methods. Exact original FP, state
mutation, initialized app singleton and original timing helper closures.
No singleton construction, real clock or live renderer/GPU behavior.
"""
import argparse,json,struct,pathlib,traceback
import frontier184 as frontier
import matrix_closure as mc
import game_state as gs
from ordered_tree_single_erase import digest
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUPS={
 "scale":("287af6911d93b8fcdcaa11e60f51677b1f0da047027d5ea71df302388161cf1e",100,5),
 "glow":("c5dfcfd09f14fc0ca23e2e1b47da6bbac533934faa6c7fb1d62b55f9c9756380",156,6),
}
CASES=32
APP,OBJ=gs.APP,gs.OBJ
POINT=0x500100
OTHER=0x600100
CLOCK=0x17e8fc4
BASEAPP=0xb2cf54
TIMING=0xa6b5c8
TICK=0xa6d470
span,put,get=gs.span,gs.put,gs.get
def f32(x):return struct.unpack("<f",struct.pack("<f",x))[0]
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def derive(data,rank,current,group):
    assert digest(data)==mc.lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols)
    mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    sha,n,count=GROUPS[group]
    g=next(g for g in rank["groups"] if g["skeleton_sha256"]==sha)
    assert len(g["members"])==count
    assert image.immutable(CLOCK,4)==struct.pack("<f",1000.)
    binding=gs.global_binding(image)
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        raw=image.file_bytes(v,size);b=dict(va=v,name=current[v]["name"],size=size,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw))
        assert v in saved and all(b[k]==saved[v][k] for k in ("name","size","aliases","body_sha256"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b,raw
    deps={}
    for v in (BASEAPP,TIMING,TICK):
        b,raw=exact(v);deps[v]=dict(b,words=words(raw))
        assert current[v]["machine_lift"] or current[v]["semantic_model"]
    assert current[BASEAPP]["semantic_model"]=="RendererVectorsFinalModel::GetBaseAppInitialized"
    assert current[TICK]["semantic_model"]=="ClockStateModel::GetTick"
    out={}
    for m in g["members"]:
        v=m["va"];row=current[v];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        b,raw=exact(v);assert b["size"]==n
        assert (b["name"].startswith("Background_") and b["name"].endswith("::SetScale(CL_Vec2<float>)")) if group=="scale" else b["name"].endswith("::GlowEffect::UpdateGlow(AvatarRenderData*)")
        ws=[w for w, in struct.iter_unpack("<I",raw)];es={};literals=[]
        for i,w in enumerate(ws):
            pc=v+4*i
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            if w&0x7c000000==0x14000000:
                t=pc+4*mc.lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+n:continue
                rec=mc.STUBS[t]
                assert w&0xfc000000==0x94000000 and rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"]
                assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                es[4*i]=dict(offset=4*i,target=t,kind="call",binding=rec,aliases=[])
                ws[i]&=0xfc000000
            if w&0x9f000000==0x90000000:
                lw=ws[i+1];assert lw&0xffc00000==0xbd400000 and (lw>>5)&31==w&31
                imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
                at=(pc&~4095)+(imm<<12)+4*((lw>>10)&4095)
                assert at==CLOCK;literals.append(at);ws[i]&=0x9f00001f
        assert es=={e["offset"]:e for e in m["edges"]} and literals==[CLOCK]
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
        assert {k:e["binding"]["target_va"] for k,e in es.items()}==({56:BASEAPP} if group=="scale" else {32:BASEAPP,36:TIMING,40:TICK,80:BASEAPP,84:TIMING,88:TICK,128:BASEAPP,132:TIMING,136:TICK})
        out[v]=dict(root=v,group=group,body=dict(b,words=words(raw)),dependencies=list(deps.values()),edges=list(es.values()),singleton=binding,immutable=dict(va=CLOCK,bytes=list(image.immutable(CLOCK,4))))
    assert len(out)==count
    return image,out
def fixture(image,d,seed):
    root=d["root"];group=d["group"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    raw=image.file_bytes(root,d["body"]["size"])
    ob=bytearray((seed*19+i*7)&255 for i in range(0xa0))
    app=bytearray(0x1048);other=bytearray(0x1c40)
    delta=[0,1,16,33,1000,0x7fffffff,0xffffffff,0x80000000][mode%8]
    flag=mode%2
    t0=[0,1,999,1000,1001,0xffffffff,0x80000000,17][mode%8]
    t1=[0xffffffff,2000,1999,0,1000,17,0x7fffffff,0x80000000][mode%8]
    tick=t0 if flag else t1
    put(app,0x1e8,delta);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    read=set();write=set();regions={};expected={};clockcalls=0;calls=0;literal=False
    def region(at,b):regions[at]=bytes(b);expected[at]=bytearray(b)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,value,n=4):put(expected[at],off,value,n);write.update(span(at+off,n))
    def singleton():
        nonlocal calls
        calls+=1
        if APP not in regions:
            region(APP,app);region(bias+gs.GOT,(bias+d["singleton"]["target_va"]).to_bytes(8,"little"))
            region(bias+d["singleton"]["target_va"],APP.to_bytes(8,"little"))
        rd(bias+gs.GOT,0,8);rd(bias+d["singleton"]["target_va"],0,8)
    def getclock():
        nonlocal clockcalls
        clockcalls+=1;singleton();rd(APP,0x1e4,1);singleton();rd(APP,0x1cc if flag else 0x1d4,4)
        return tick
    if group=="scale":
        x=gs.fbits([0.,-0.,0.5,-1.25,2.,4.,-4.,1.][mode%8])
        y=gs.fbits([3.,2.,-7.,0.,1.,-2.,4.,1.][mode%8])
        oldx=x if mode%4 in (0,1) else gs.fbits(7.5)
        oldy=x if mode%4==0 else gs.fbits(-8.)
        speed=gs.fbits(mode*0.25-2)
        put(ob,0x28,oldx);put(ob,0x2c,oldy);put(ob,0x9c,speed)
        region(OBJ,ob);region(POINT,struct.pack("<II",x,y))
        rd(OBJ,0x28,4);rd(POINT,0,4)
        same=gs.fval(oldx)==gs.fval(x)
        if same:rd(OBJ,0x2c,4)
        if not same or gs.fval(oldy)!=gs.fval(x):
            wr(OBJ,0x28,x);wr(OBJ,0x2c,x);singleton();rd(APP,0x1e8,4);literal=True
            signed=delta if delta<0x80000000 else delta-(1<<32)
            speed_new=f32(f32(signed)/1000.);wr(OBJ,0x9c,gs.fbits(f32(speed_new+speed_new)))
        args=[OBJ,POINT];inputs=[root,seed,0,x,y,oldx,oldy,speed,delta]
        output_offsets=[0x28,0x2c,0x9c];output_widths=[4,4,4]
    else:
        present=int(mode not in (0,8));initialized=int(mode%4!=1)
        old=[0,(tick-1000)&gs.MASK,(tick-999)&gs.MASK,(tick-1001)&gs.MASK][mode%4]
        threshold=gs.fbits([1.,0.0,1.,1.,2.,0.5,0.25,1.][mode%8])
        oldactive=mode%2;flags=[0,0x10,0x10000,0x10010][mode//2%4]
        put(ob,0,old);put(ob,4,threshold);put(ob,8,initialized,1);put(ob,9,oldactive,1);put(other,0x1c3c,flags)
        region(OBJ,ob);region(OTHER,other);args=[OBJ,OTHER if present else 0]
        if present:
            rd(OBJ,8,1)
            if not initialized:
                wr(OBJ,0,getclock());wr(OBJ,8,0x101,2)
            rd(OTHER,0x1c3c,4);wr(OBJ,9,int(not flags&0x10000),1)
            # TBNZ #0x10 tests bit index 16 (mask 0x10000).
            if not flags&0x10000:
                now=getclock();rd(OBJ,0,4);rd(OBJ,4,4);literal=True
                elapsed=f32(f32((now-get(expected[OBJ],0))&gs.MASK)/1000.)
                if elapsed>gs.fval(threshold):wr(OBJ,0,getclock())
        inputs=[root,seed,1,present,initialized,oldactive,old,threshold,flags,flag,t0,t1]
        output_offsets=[0,8,9];output_widths=[4,1,1]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    assert not tls and immutable==([(CLOCK+i,b) for i,b in enumerate(struct.pack("<f",1000.))] if literal else [])
    assert trace.count(root)==1 and trace.count(BASEAPP)==calls and trace.count(TIMING)==trace.count(TICK)==clockcalls
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    # Exact original bytes of every dynamically reached defined closure body.
    allowed={b["va"]:b for b in d["dependencies"]}
    for b in proof["closure"]:
        if b["va"] in allowed:assert b["sha256"]==allowed[b["va"]]["body_sha256"] and b["words"]==allowed[b["va"]]["words"]
        else:assert b["va"] in mc.STUBS and mc.STUBS[b["va"]]["words"]==b["words"]
    result=[get(expected[OBJ],off,n) for off,n in zip(output_offsets,output_widths)]+[calls,clockcalls]
    return dict(va=root,seed=seed,inputs=inputs,result=result,trace=trace,reads=reads,writes=writes,immutable=immutable,tls=tls,slot_reads=slots,fpsr=fpsr,**proof)
def generate(a):
    current,rank=frontier.load(a.catalog,a.delta,a.inspection);image,ds=derive(a.elf.read_bytes(),rank,current,a.group)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"render_timing_fixtures.txt").open("w") as f:
        f.write("gt403-render-timing-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(image,d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=frontier.CATALOG,source_delta_artifact=frontier.DELTA,inspection_artifact=frontier.RANK,group=a.group,
        models=models,cases=cases,structural_rejections=[],rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"render_timing_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(rejected)} replay rejects")
    assert len(models)==GROUPS[a.group][2] and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","delta","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--group",choices=GROUPS,required=True)
    generate(p.parse_args())
