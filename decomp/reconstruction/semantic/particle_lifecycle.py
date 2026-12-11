#!/usr/bin/env python3
"""Bounded emitter handle disable, nonemitting timer/expiry, and system loop.
Exact locally bound original code and immutable default bytes. No creation,
emission, arbitrary particle virtual calls, ownership transfer or live ABI.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
CASES=32
CATALOG=16542290214
INSPECTION=16542117684
ROOTS={0xbadd74:("ToggleExistingOrDisable",0),0xf1f72c:("UpdateBeforeEmissionOrExpire",1),0xbae128:("UpdateInactiveParticlesBoundedEmitters",2)}
POOL=0x700100
HANDLE=0x800100
POS=0x900100
P1=0xa00100
P2=0xb00100
STRIDE=0x288
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def f(v):return fval(fbits(v))
def signed(v):return v if v<0x80000000 else v-(1<<32)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    defaults=image.immutable(0x18088e0,16);denom=image.immutable(0x17e8fc4,4)
    assert defaults is not None and denom is not None and fval(get(denom,0))>0
    delta=[0,1,10,16,33,100,125,250][seed%8];dt=f(f(float(signed(delta)))/fval(get(denom,0)))
    index=[0,1,7,15,16,24,30,31][seed%8]
    enable=int(seed//4%4==0);mode=seed//4%8
    world=bytearray((i*13+seed*17)&255 for i in range(0x100))
    pool=bytearray((i*7+seed*11)&255 for i in range(32*STRIDE))
    p1=bytearray(3*0x68);p2=bytearray(3*0x280)
    count=[0,1,2,3,0xffffffff,0,1,3][seed%8]
    put(world,0,count);put(world,8,P1,8);put(world,0x18,P2,8);put(world,0x20,POOL,8)
    app=bytearray(0x1048);put(app,0x1e8,delta)
    for i in range(32):
        o=i*STRIDE;put(pool,o+4,0,1);put(pool,o,0x10000+i*19+seed);put(pool,o+0x70,0x40+i*7+seed)
    def setup(i,m):
        o=i*STRIDE
        put(pool,o+4,0 if m==0 else 1,1)
        put(pool,o+0x70,0 if m==1 else 0x40+i*7+seed)
        delay=f(dt+.125) if m==2 else 0.
        timer=f(dt+.25) if m in (3,4,5) else 0.
        count2=2+seed%5 if m in (2,3,4,5) else 0
        life=f(dt+.5) if m==3 or m==7 else 0.
        put(pool,o+0x7c,fbits(delay));put(pool,o+0x30,fbits(timer));put(pool,o+0x94,fbits((seed%9-4)*.125))
        put(pool,o+0x20,count2);put(pool,o+0x74,1,1);put(pool,o+0x24,1 if m==7 else 0,1)
        put(pool,o+0x2c,1 if m==5 else 0,1);put(pool,o+0x28,fbits(life))
    setup(index,mode)
    if kind==2:
        # Mix active and inactive entries at multiple strides, exercising
        # nonzero bounded particle count with both particle arrays inactive.
        for i in range(32):setup(i,(seed+i)%8)
    handle=[index,get(pool,index*STRIDE),get(pool,index*STRIDE+0x70)]
    if kind==0:
        if mode==2:handle[0]=0xffffffff
        elif mode==3:handle[0]=32
        elif mode==4:handle[2]^=1
        elif mode==5:handle[1]^=1
        # valid on/off or invalid off only; creation deliberately excluded.
        if mode>=2:enable=0
    regions={};expected={};read=set();write=set();imm={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,o,n):read.update(span(at+o,n))
    def wr(at,o,v,n=4):put(expected[at],o,v,n);write.update(span(at+o,n))
    def val(at,o,n=4):return get(expected[at],o,n)
    def literal(at,data):imm.update({at+i:v for i,v in enumerate(data)})
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8);rd(gs.APP,0x1e8,4);literal(0x17e8fc4,denom)
    def reset(i):
        o=i*STRIDE
        def w(off,v,n):wr(POOL,o+off,v,n)
        literal(0x18088e0,defaults)
        w(0x18,0x100000000,8);w(0x5c,0x3f8000003f800000,8)
        for off,n in ((0x70,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):
            w(off,0,n)
        w(0x78,0x3f800000,8);w(0x44,int.from_bytes(defaults,"little"),16)
    def disable(i):
        o=i*STRIDE
        wr(POOL,o+4,0,1);wr(POOL,o+0x70,0);wr(POOL,o+0x98,0);reset(i)
    def update(i):
        o=i*STRIDE
        def r(off,n=4):rd(POOL,o+off,n);return val(POOL,o+off,n)
        def w(off,v):wr(POOL,o+off,v)
        if not r(4,1) or not r(0x70):return
        singleton();delay=f(fval(r(0x7c))-dt);w(0x7c,fbits(delay))
        if delay>0:return
        timer=f(fval(r(0x30))-dt);age=f(fval(r(0x94))+dt);w(0x30,fbits(timer));w(0x94,fbits(age))
        if timer<=0:
            assert r(0x74,1) and signed(r(0x20))<1
        if timer<=0 or signed(r(0x20))<=0:
            life_flag=bool(r(0x24,1))
        else:life_flag=True
        if life_flag:
            life=f(fval(r(0x28))-dt);w(0x28,fbits(life))
            if life>0 or r(0x2c,1):return
        disable(i)
    region(gs.OBJ,world);region(POOL,pool);region(HANDLE,struct.pack("<3I",*handle));region(POS,struct.pack("<2f",1.,-2.));region(P1,p1);region(P2,p2)
    args=[gs.OBJ,HANDLE,enable,POS]
    if kind==0:
        rd(HANDLE,0,4)
        valid=False
        if handle[0]<32:
            o=handle[0]*STRIDE;rd(gs.OBJ,0x20,8);rd(POOL,o+0x70,4);rd(HANDLE,8,4)
            if val(POOL,o+0x70)==handle[2]:
                rd(POOL,o,4);rd(HANDLE,4,4);valid=val(POOL,o)==handle[1]
        assert not enable or valid
        if not enable and valid:disable(handle[0]);wr(HANDLE,0,MASK)
    elif kind==1:
        args=[POOL+index*STRIDE];update(index)
    else:
        args=[gs.OBJ];rd(gs.OBJ,0,4)
        for i in range(max(0,signed(count))):
            rd(gs.OBJ,8,8);rd(P1,i*0x68+8,4);rd(gs.OBJ,0x18,8);rd(P2,i*0x280+0x23c,4)
        for i in range(32):
            rd(gs.OBJ,0x20,8);rd(POOL,i*STRIDE+4,1)
            if val(POOL,i*STRIDE+4,1):update(i)
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items()) and tls==(list(range(0x28,0x30)) if kind==0 else [])
    initial=[v for i in range(32) for v in pool[i*STRIDE:i*STRIDE+160]]
    actual=[v for i in range(32) for v in bytes(u.mem_read(POOL+i*STRIDE,160))]
    result=list(struct.unpack("<3I",bytes(u.mem_read(HANDLE,12))))+actual
    vals=[root,seed,kind,index,enable,delta,get(denom,0),*defaults,*handle,*initial]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23651
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-handle-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-lifecycle-fixtures.txt").open("w") as f:
        f.write("gt403-particle-lifecycle-v1\n")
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
            accepted.append(dict(**r,model="ParticleLifecycleModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded 32 initialized emitter slots, valid enable or valid/invalid disable, finite nonemitting timer and expiration, bounded inactive particle arrays, exact immutable defaults, no creation or virtual particle calls")
    (a.out/"particle-lifecycle-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
