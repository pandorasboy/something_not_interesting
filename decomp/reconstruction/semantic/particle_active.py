#!/usr/bin/env python3
"""Active finite ParticleV2 update and successful pet emitter launch.
Exact original local code; no curves, texture callbacks, RNG, emission,
arbitrary follow pointers, or saturated nonzero launch.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_v2_state as pv
import particle_init as pi
CASES=32
CATALOG=16554840396
INSPECTION=16552270995
ROOTS={0xfbb444:("UpdateFiniteActive",0),0xbae778:("LaunchPetParticleV2Bounded",1)}
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def f(v):return fval(fbits(v))
def signed(v):return v if v<0x80000000 else v-(1<<32)
def update_fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    a=bytearray((i*13+seed*17)&255 for i in range(0x280))
    app_present=True;active=seed not in (0,1)
    delta=[0,1,10,16,33,100,125,250][seed%8]
    life=[.5,1.,2.,4.][seed//4%4]
    age=life-.125 if seed%8==7 else (seed%5)*.03125
    for off in (0x1f8,0x200,0x208,0x210,0x218,0x220,0x228):put(a,off,0,8)
    for off in (0x80,0x98,0xb0,0xe8):put(a,off,0,8)
    for off in (0x1f1,0x141,0xf1,0x150,0x10d,0x10e,0xfc,0x15c,0x164,0x178,0x1a0,0x1a1,0x1d3,0x1db):put(a,off,0,1)
    for i,off in enumerate((0x88,0x140,0xa0,0xf0,0xb8,0x1d9,0x148,0x10c,0x134,0xd4,0x1da)):
        put(a,off,(seed>>(i%5))&1,1)
    floats={0x2c:age,0x17c:life,0x6c:1.25,0x70:-2.5,0x74:-.75,0x78:3.5,0x138:.125,0x13c:-.25,
        0x1e4:.5,0x8c:-10.,0x90:35.,0xd8:1.25,0xdc:.75,0xe0:.5,0xe4:2.,0xa4:-3.,0xa8:5.,
        0x100:.875,0x104:.125,0x118:0.,0x11c:.125,0x120:.375,0x124:.625,0x128:.875,0x12c:.25,0x130:.5,
        0x180:float(seed)-4.,0x184:3.-seed*.5,0x144:0. if seed%3==0 else 15.,0xcc:.125,0xd0:0. if seed%3 else .25}
    for off,v in floats.items():put(a,off,fbits(v))
    frames=[0,1,2,3][seed%4];put(a,0xc8,frames);put(a,0x27c,seed%max(1,frames));put(a,0x250,6 if seed&1 else 8);put(a,0x23c,43+seed)
    divisor=image.immutable(0x17e8fc4,4);constant=image.immutable(0x180e018,8)
    assert divisor is not None and constant is not None
    cv=int.from_bytes(constant,"little")
    app=bytearray(0x1048);put(app,0x1ba,int(active),1);put(app,0x1e8,delta)
    regions={gs.OBJ:bytes(a),bias+gs.GOT:struct.pack("<Q",bias+binding["target_va"]),bias+binding["target_va"]:struct.pack("<Q",gs.APP if app_present else 0)}
    if app_present:regions[gs.APP]=bytes(app)
    rd=span(bias+gs.GOT,8)|span(bias+binding["target_va"],8);wr=set();b=bytearray(a);expected_imm=[]
    def read(o,n=4):rd.update(span(gs.OBJ+o,n));return get(b,o,n)
    def write(o,v,n=4):put(b,o,v,n);wr.update(span(gs.OBJ+o,n))
    def rr(o):return fval(read(o))
    def ww(o,v):write(o,fbits(v))
    def flag(o):return read(o,1)!=0
    def mix(x,y,t):return f(x+f(f(y-x)*t))
    if app_present:rd|=span(gs.APP+0x1ba,1)
    if app_present and active:
        rd|=span(gs.APP+0x1e8,4);expected_imm.extend((0x17e8fc4+i,v) for i,v in enumerate(divisor))
        dt=f(f(float(signed(delta)))/fval(get(divisor,0)));age=f(rr(0x2c)+dt);life=rr(0x17c);t=f(age/life)
        read(0x1f8,16);ww(0x2c,age)
        read(0x6c,8);v=[fval(get(b,o)) for o in (0x6c,0x70)];write(0x254,get(b,0x6c,8),8);write(0x264,read(0x1e4));interp=flag(0x88)
        if interp:
            read(0x74,8);v=[mix(v[i],fval(get(b,0x74+i*4)),t) for i in range(2)]
            for i,x in enumerate(v):ww(0x254+i*4,x)
        assert not flag(0x1f1)
        if flag(0x140):
            rr(0x2c);read(0x138,8);read(0x254,8)
            v=[f(v[i]+f(fval(get(b,0x138+i*4))*age)) for i in range(2)]
            for i,x in enumerate(v):ww(0x254+i*4,x)
        assert not read(0x228,8);angle=rr(0x8c);ang=flag(0xa0);ww(0x1c,angle)
        if ang:
            assert not flag(0x141);read(0x8c,8);angle=mix(angle,fval(get(b,0x90)),t);ww(0x1c,angle)
        assert not read(0x228,8)
        read(0xd8,8);sc=[fval(get(b,0xd8+i*4)) for i in range(2)];scale=flag(0xf0)
        for i,x in enumerate(sc):ww(0x25c+i*4,x)
        if scale:
            assert not flag(0xf1);read(0xe0,8)
            for i,x in enumerate(sc):ww(0x25c+i*4,mix(x,fval(get(b,0xe0+i*4)),t))
        assert not flag(0x150)
        spin=rr(0xa4);spinmix=flag(0xb8);ww(0x278,spin)
        if spinmix:spin=mix(spin,rr(0xa8),t);ww(0x278,spin)
        if flag(0x1d9) and flag(0x148):spin=-spin;ww(0x278,spin)
        alpha=rr(0x100);alphamix=flag(0x10c);ww(0x274,alpha)
        if alphamix:
            rr(0x2c);rr(0x118);assert not flag(0x10d) and not flag(0x10e) and not flag(0xfc)
            ww(0x274,mix(alpha,rr(0x104),t))
        assert not flag(0x15c)
        read(0x11c,8);rgb=[fval(get(b,0x11c)),fval(get(b,0x120)),rr(0x124)]
        if flag(0x134):
            read(0x128,8);read(0x130)
            rgb=[mix(x,fval(get(b,0x128+i*4)),t) for i,x in enumerate(rgb)]
        assert not flag(0x164)
        flag(0x178)
        for i,x in enumerate(rgb):ww(0x268+i*4,x)
        assert not read(0x228,8);read(0x254,8);read(0x180,8)
        for i in range(2):ww(0x180+i*4,f(fval(get(b,0x180+i*4))+f(v[i]*dt)))
        assert not flag(0x141)
        offset=rr(0x144);angle=rr(0x1c)
        if offset!=0.:angle=f(offset+angle);ww(0x1c,angle)
        spin=rr(0x278);rr(0x2c);assert not flag(0x1a0);ww(0x1c,f(angle+f(spin*age)))
        frames=read(0xc8);assert not flag(0x1d3)
        if frames>=2:
            advance=flag(0xd4)
            if not advance:advance=read(0x27c)<frames-1
            timer=rr(0xd0)
            if timer<=0. and advance:
                frame=read(0x27c);toggle=flag(0x1da);write(0x27c,0 if frame+1>=frames else frame+1)
                if toggle:
                    mode=read(0x250)
                    if mode in (6,8):write(0x250,8 if mode==6 else 6)
                timer=rr(0xcc);ww(0xd0,timer)
            ww(0xd0,f(timer-dt))
        assert not flag(0x1db)
        read(0x210,16);assert read(0x23c)!=0x207
        rr(0x2c);rr(0x17c)
        if age<life:assert not read(0x228,8)
        else:
            assert not flag(0x1a0)
            write(8,0);write(0x23c,0)
            for o,n in pv.ZEROS:write(o,0,n)
            for o,n in pv.ONES:write(o,int.from_bytes(struct.pack("<I",0x3f800000)*n,"little"),4*n)
            write(0x14c,2);write(0xd4,1,1);write(0x174,1);write(0x1e4,cv,8)
            read(0x1f8,16);read(0x210,16);write(0x200,0,8);write(0x218,0,8)
            for o,n in pv.LAST:write(o,0,n)
            write(0x250,1);expected_imm.extend((0x180e018+i,v) for i,v in enumerate(constant))
    u,trace,fpsr,reads,writes,imm,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,rd,rd,wr,wr,qargs={})
    assert imm==sorted(expected_imm) and tls==list(range(0x28,0x30))
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==(b if at==gs.OBJ else blob)
    result=list(bytes(u.mem_read(gs.OBJ,len(a))));vals=[root,seed,kind,int(app_present),int(active),delta,get(divisor,0),cv,*a]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,inputs=vals,result=result,**proof)

INIT,TABLE,TARGETS=pi.INIT,pi.TABLE,pi.TARGETS
POOL,POS,OFFSET,COLOR,HANDLE,LOGIC,WORLD,STRIDE=pi.POOL,pi.POS,pi.OFFSET,pi.COLOR,pi.HANDLE,pi.LOGIC,pi.WORLD,pi.STRIDE
def launch_fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);meta=pi.table_proof(image)
    typ=pi.TYPES[seed];profile=seed//2 if seed<28 else 14
    index=[0,1,7,15,16,24,30,31][seed%8]
    pos=[fbits((seed%9-4)*1.25),fbits((seed%7-3)*.5)]
    duration=fbits((seed%11-5)*.25)
    loop=seed&1
    offset=[fbits((seed%5-2)*.125),fbits((seed%7-3)*.25)]
    color=[fbits(v) for v in (seed*7-31,255-seed*3,seed*13)]
    defaults=image.immutable(0x18088e0,16);divisor=image.immutable(0x17e37e0,4)
    assert defaults==bytes.fromhex("0000803f0000803f0000803f01000000") and divisor==bytes.fromhex("00007f43")
    pool=bytearray((i*13+seed*17)&255 for i in range(32*STRIDE))
    for i in range(32):
        off=i*STRIDE;put(pool,off,[0,1,0x7fffffff,0xffffffff][(seed+i)%4]);put(pool,off+4,1,1);put(pool,off+0x1c,10000+i)
    mode=seed%7
    if mode<4:
        for i in (index,31):put(pool,i*STRIDE+4,0,1)
        if index>1:put(pool,0x1c,0x80000000)
    elif mode<7:
        for i in (index,31):put(pool,i*STRIDE+0x1c,[0x80000000,9998,0xffffffff][mode-4])
    # mode7 all occupied and priorities >=9999 -> no selection.
    handle=[0x12345678+seed,0xabcdef00+seed,typ]
    ob=bytearray(0x40);put(ob,0x20,POOL,8)
    app=bytearray(0x1048);put(app,0xa08,LOGIC,8);logic=bytearray(0x100);put(logic,0xf8,WORLD,8)
    regions={};expected={};rd=set();wr=set();extra={};closure={};slots={};bindings={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def read(at,n):rd.update(span(at,n))
    def write(at,off,v,n=4):put(expected[at],off,v,n);wr.update(span(at+off,n))
    def literal(at,b):assert image.immutable(at,len(b))==b;extra[bias+at]=b
    def stub(plt,target):
        rec=mc.STUBS[plt];assert rec["kind"]=="defined_plt" and rec["target_va"]==target
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        n,=set(n for n,_ in mc.IMAGE_SYMBOLS[1][target]);assert 4<=n<=14868
        assert target+n<=mc.NEXT_START.get(target,target+n)
        if target!=root:closure[target]=image.file_bytes(target,n)
    region(POOL,pool);region(gs.OBJ,ob);region(POS,struct.pack("<2I",*pos));region(OFFSET,struct.pack("<2I",*offset));region(COLOR,struct.pack("<3I",*color));region(HANDLE,struct.pack("<3I",*handle))
    def init(i,p,d,l):
        o=i*STRIDE
        region(bias+gs.GOT,struct.pack("<Q",bias+binding["target_va"]));region(bias+binding["target_va"],struct.pack("<Q",gs.APP));region(gs.APP,app);region(LOGIC,logic);region(WORLD,bytes(32))
        read(bias+gs.GOT,8);read(bias+binding["target_va"],8);read(gs.APP+0xa08,8);read(LOGIC+0xf8,8)
        stub(0x966850,0xbe8824);stub(0x9252e0,0xb330cc)
        def w(off,v,n=4):write(POOL,o+off,v,n)
        w(0x260,0,1);w(5,l&1,1);literal(0x18088e0,defaults)
        w(0x18,0x100000000,8);w(0x5c,0x3f8000003f800000,8)
        for off,n in ((0x70,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):
            w(off,0,n)
        w(0x78,0x3f800000,8);w(0x44,int.from_bytes(defaults,"little"),16)
        w(4,1,1);read(POOL+o,4);w(0,(get(pool,o)+1)&MASK);w(0x70,typ);w(8,p[0]);w(12,p[1]);w(0x18,d)
        if profile<14:
            b=image.immutable(TABLE+4*(typ-1),4);assert TABLE+struct.unpack("<i",b)[0]==TARGETS[profile];literal(TABLE+4*(typ-1),b)
        if profile in (0,12):w(0x50,1);w(0x28,0)
        elif profile in (1,4,13):w(0x20,1);w(0x50,1)
        elif profile==2:w(0x50,8);w(0x20,1);w(0x28,0x461c3c00);w(0x30,0)
        elif profile==3:w(0x20,1);w(0x28,0)
        elif profile==5:w(0x20,1);w(0x2c,1,1)
        elif profile==6:w(0x20,1);w(0x50,1);w(0x28,0x3e800000);w(0x34,0x3e800000)
        elif profile in (7,8):
            if profile==7:w(0x34,0x447a0000)
            w(0x20,1);w(0x50,1);w(0x2c,1,1);w(0x24,1,1)
        elif profile==9:w(0x50,1)
        elif profile==10:w(0x28,0x3e800000);w(0x20,1);w(0x50,1)
        elif profile==11:w(0x28,0x3f4ccccd);w(0x20,1);w(0x34,0x3dcccccd);w(0x50,1)
    selected=MASK;ret=0
    args=[gs.OBJ,typ,POS,OFFSET]
    if typ:
        read(gs.OBJ+0x20,8);read(POS,8);minv=9999
        for i in range(32):
            off=i*STRIDE;read(POOL+off+4,1)
            if not pool[off+4]:selected=i;break
            read(POOL+off+0x1c,4);pri=signed(get(pool,off+0x1c))
            if pri<minv:minv=pri;selected=i
        assert selected!=MASK
        stub(0x933740,INIT)
        init(selected,pos,0,0)
        read(gs.OBJ+0x20,8);read(OFFSET,8)
        for j in range(2):write(POOL,selected*STRIDE+0x54+j*4,offset[j])
    # The zero type is an original early return, not a saturated launch.

    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(root,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={0:duration})
    assert tls==(list(range(0x28,0x30)) if kind else [])
    assert imm==sorted((at-bias+j,v) for at,b in extra.items() for j,v in enumerate(b))
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace);switches=0
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if pc==0xf1be1c:assert owner==INIT and profile<14 and nxt==TARGETS[profile];switches+=1
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and switches==int(selected!=MASK and profile<14)
    actual=bytes(u.mem_read(POOL,len(pool)))
    def vars(p):return [v for i in range(32) for v in p[i*STRIDE:i*STRIDE+160]]
    vals=[root,seed,kind,index,typ,duration,loop,*pos,*offset,*color,*defaults,*handle,*[pool[i*STRIDE+0x260] for i in range(32)],*vars(pool)]
    result=[ret,*struct.unpack("<3I",bytes(u.mem_read(HANDLE,12))),*[actual[i*STRIDE+0x260] for i in range(32)],*vars(actual)]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],switch_proof=meta,selected=selected,switches=switches,inputs=vals,result=result,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])


def fixture(image,root,raw,kind,seed,binding):
    return (update_fixture if kind==0 else launch_fixture)(image,root,raw,kind,seed,binding)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23675
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-active-fixtures.txt").open("w") as f:
        f.write("gt403-particle-active-v1\n")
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
            accepted.append(dict(**r,model="ParticleActiveModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="finite active ParticleV2 update, interpolation, movement, animation and expiration, concrete successful pet launch or zero type, exact selected initializer arms; no arbitrary callback, random, emission, saturated nonzero launch")
    (a.out/"particle-active-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
