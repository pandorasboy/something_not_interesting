#!/usr/bin/env python3
"""Pre-emission renderer timers, initialized singleton and hood logic dependency.
All side effects are bounded by original instruction branches. No particle
allocation, sleeping-bed lookup, singleton construction, or arbitrary import.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback,math
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16524919937
INSPECTION=16518245139
ROOTS={0x1104644:("PhoenixScarfUpdate",0),0x110467c:("PhoenixScarfAddParticlesBeforeEmission",1),
       0x107d784:("AmbuLanceUpdateTimer",2),0x100b960:("AnimatedHoodLogicsUpdate",3),0xdbe234:("GetAvatarRendererInitialized",4)}
OTHER=0x700100
A=0x900100
B=0xa00100
CHILD=0xb00100
RENDERER=0xc00100
NODE=0xd00100
AVATAR_GOT=0x1df9d68
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def s32(x):return x if x<0x80000000 else x-(1<<32)
def avatar_binding(image):
    rels=image.reloc_by_offset[AVATAR_GOT];assert len(rels)==1
    r=rels[0];sym=None
    if r.kind==1027 and not r.symbol:va=r.addend
    else:
        assert r.kind in (257,1025) and r.symbol and r.addend==0
        sym=image.symbols[r.symbol]
        assert sym["section"] not in (0,0xfff1,0xfff2) and sym["info"]&15==1 and sym["size"]>=8
        va=sym["va"]
    seg=image.segment(va,8);sec=image.section(va,8)
    assert seg is not None and seg[4]&2 and not seg[4]&1 and va%8==0 and va!=AVATAR_GOT
    assert sec is not None and image.sections[sec][2]&3==3
    assert not image.overlaps_reloc(va,8) and seg not in image.unknown_relocation_segments
    return dict(got_va=AVATAR_GOT,target_va=va,relocation=gs.asdict(r),symbol=sym,classification="synthetic_initialized_avatar_renderer_pointer")

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed//2%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    present=int(seed%7!=0);action=[0,4,4,2,3,5,6,8][seed//4%8]
    suppress=seed//4%2;blocked=seed//8%2;child_present=int(seed%5!=0)
    key=[0,1,2,3,4,5,7,9][seed%8];has_node=seed//8%2
    if not has_node:key=0xffffffff
    delta=[0,1,100,125,250,500,1000,2000][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    def const(va):
        blob=image.immutable(va,4);assert blob is not None
        v=int.from_bytes(blob,"little");assert math.isfinite(fval(v));return v
    threshold=const(0x180018c);denom=const(0x17e8fc4);amb_threshold=const(0x17e4b0c)
    assert fval(denom)>0
    phoenix=fbits(fval(threshold)-(1+(seed%4))*.125)
    amb=fbits([0.,.125,.25,.5,1.,2.5,2.75,-.25][seed%8])
    prev=[0,4,2,4,255,0,4,5][seed%8];hoodprev=[0,1,4,0,3,255,0,4][seed%8]
    stamp1=[0,tick,(tick-1)&MASK,(tick+1)&MASK][seed//4%4]
    stamp2=[0,(tick-100)&MASK,tick,(tick+1)&MASK][seed//2%4]
    oldchild=(seed*0x1010101+0xa5)&MASK
    delay=[0,1,99,100,101,0x7fffffff,0xfffffffe,0xffffffff][seed%8]
    limit=[0,1,100,0xffffffff][seed//2%4]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0x1e8,delta)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x18,OTHER if present else 0,8)
    put(b,0x1d38,action,1);put(b,0x1e11,suppress,1);put(b,0x1c3e,blocked,1)
    put(b,0x1ed0,phoenix);put(b,0x1ee0,amb);put(b,0x26e8,prev,1)
    if kind==3:
        put(a,8,OTHER if present else 0,8);put(a,0x28,CHILD if child_present else 0,8)
        put(a,0x14,hoodprev);put(a,0x18,stamp1);put(a,0x1c,stamp2);put(a,0x20,delay);put(a,0x30,limit)
    renderer=bytearray(0x200);put(renderer,0x168,NODE if has_node else 0,8)
    node=bytearray(0x30);put(node,0x20,key)
    child=bytearray(0x30);put(child,0,oldchild)
    regions={};expected={};read=set();write=set();imm={};metadata=[];base_called=False
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def constant(va,v):
        imm.update({va+i:b for i,b in enumerate(v.to_bytes(4,"little"))})
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def dt():singleton();rd(gs.APP,0x1e8,4)
    def base():
        nonlocal base_called
        base_called=True
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    def renderer_pointer():
        rec=avatar_binding(image);metadata.append(rec);p=bias+rec["target_va"]
        region(bias+AVATAR_GOT,p.to_bytes(8,"little"));region(p,RENDERER.to_bytes(8,"little"))
        rd(bias+AVATAR_GOT,0,8);rd(p,0,8)
    def shadows():
        rd(RENDERER,0x168,8)
        if not has_node:return False
        for k in (1,2,4):
            rd(NODE,0x20,4);rd(NODE,0x18 if key<k else 0x10,8)
            if key==k:return True
        return False
    def advance(v):
        return fval(fbits(fval(v)+fval(fbits(fval(fbits(float(s32(delta))))/fval(denom)))))
    region(gs.OBJ,a);region(OTHER,b);region(CHILD,child);region(RENDERER,renderer);region(NODE,node)
    if kind in (0,1):
        if kind==0:base();rd(gs.OBJ,0x18,8)
        if kind==1 or present:
            rd(gs.OBJ,0x18,8)
            if present:
                rd(OTHER,0x1d38,1);assert action!=9
                rd(gs.OBJ,0x18,8);rd(OTHER,0x1e11,1)
                if not suppress:
                    rd(OTHER,0x1c3e,1)
                    if not blocked:
                        rd(OTHER,0x1ed0,4);constant(0x180018c,threshold)
                        assert fval(phoenix)<fval(threshold)
                        dt();constant(0x17e8fc4,denom);rd(gs.OBJ,0x18,8)
                        wr(OTHER,0x1ed0,fbits(advance(phoenix)))
    elif kind==2:
        rd(gs.OBJ,0x18,8)
        if present:
            base();renderer_pointer()
            if not shadows():
                rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1);dt();rd(OTHER,0x1ee0,4)
                constant(0x17e8fc4,denom);value=advance(amb)
                wr(OTHER,0x1ee0,fbits(value));rd(OTHER,0x26e8,1)
                if action==4:constant(0x17e4b0c,amb_threshold);reset=value>fval(amb_threshold) or prev!=4
                else:reset=value>2.5 or prev==4
                if reset:wr(OTHER,0x1ee0,0)
                wr(OTHER,0x26e8,action,1)
    elif kind==3:
        rd(gs.OBJ,8,8)
        if present:
            rd(gs.OBJ,0x28,8)
            if child_present:
                rd(OTHER,0x1d38,1);rd(gs.OBJ,0x14,4)
                if action:
                    if not hoodprev:clock();wr(gs.OBJ,0x18,tick)
                    clock();rd(gs.OBJ,0x1c,8)
                    if (tick-stamp2)&MASK>delay:
                        clock();rd(gs.OBJ,0x18,4);rd(gs.OBJ,0x30,4);rd(gs.OBJ,0x28,8)
                        wr(CHILD,0,2 if (tick-cur(gs.OBJ,0x18))&MASK>limit else 1)
                else:
                    if hoodprev:clock();wr(gs.OBJ,0x1c,tick)
                    clock();rd(gs.OBJ,0x1c,8)
                    if (tick-cur(gs.OBJ,0x1c))&MASK>delay:rd(gs.OBJ,0x28,8);wr(CHILD,0,0)
                wr(gs.OBJ,0x14,action)
    else:renderer_pointer()
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items())
    assert tls==list(range(0x28,0x30)) if base_called or kind in (0,1) and (kind==1 or present) else not tls
    ret=0
    if kind==4:ret=u.reg_read(ac.UC_ARM64_REG_X0);assert ret==RENDERER
    fields=[(gs.OBJ,0x100,4),(gs.OBJ,0x104,4),(gs.OBJ,0x108,4),(OTHER,0x1ed0,4),(OTHER,0x1ee0,4),(OTHER,0x26e8,1)]
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    result+=([get(bytes(u.mem_read(gs.OBJ+off,4)),0) for off in (0x14,0x18,0x1c)]+[get(bytes(u.mem_read(CHILD,4)),0)] if kind==3 else [hoodprev,stamp1,stamp2,oldchild])
    result+=[ret]
    vals=[root,seed,kind,tick,flags,count,n2,cached,oldframe,oldalt,divisor,present,action,suppress,blocked,child_present,key,delta,phoenix,prev,hoodprev,stamp1,stamp2,oldchild,delay,limit,flag,t0,t1,amb,RENDERER,threshold,denom,amb_threshold]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,metadata=metadata,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23579
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-clock-dependencies-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-clock-dependencies-v1\n")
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
            accepted.append(dict(**r,model="RendererClockDependenciesModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer, Phoenix before emission and non-sleeping action; exact initialized avatar renderer pointer and bounded shadow tree; initialized hood child, unsigned clock wraparound; FPCR 0")
    (a.out/"renderer-clock-dependencies-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
