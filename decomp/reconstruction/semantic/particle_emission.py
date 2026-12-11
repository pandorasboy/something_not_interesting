#!/usr/bin/env python3
"""Exact original positive-count emission: actual type 477 loop, AddV2 and
settings reset, position/color/lifetime/alpha/target, optional override velocity.
No allocator, random, callbacks, live texture resources, or special exit.
Only exact root/hash uses expanded guarded stack.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_v2_state as pv
CASES=32
CATALOG=16554840396
INSPECTION=16554478557
ROOTS={0xf1f898:("EmitType477Bounded",0)}
ROOT=0xf1f898
SIZE=614364
SHA="2159faae86abbee00d9837318f93c56a7aabf5599a248bd6abb4d95738b03a0f"
TABLE=0x180bbb8
TABLE_SHA="9d1f95d2b4d5d2e3b51d970d7dbd8021344eb9bc5a2d84db84aa28021b866d80"
TYPE=477
TARGET=0xf4defc
POOL=0x700100
LOGIC=0x800100
WORLD=0x900100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
def f(v):return fval(fbits(v))
_cache=None
def table_proof(image):
    global _cache
    if _cache is not None and _cache[0] is image:return _cache[1]
    b=image.file_bytes(ROOT,SIZE);assert hashlib.sha256(b).hexdigest()==SHA
    t=image.immutable(TABLE,1395*4);assert t is not None and hashlib.sha256(t).hexdigest()==TABLE_SHA
    targets=[TABLE+v for v, in struct.iter_unpack("<i",t)]
    assert all(ROOT<=v<ROOT+SIZE and v%4==0 for v in targets) and targets[TYPE-1]==TARGET
    assert struct.unpack("<I",image.file_bytes(0xf22cf4,4))[0]==0xd61f0120
    proof=dict(body_sha256=SHA,table_sha256=TABLE_SHA,count=len(targets),type=TYPE,target=TARGET,stack_size=0x8000)
    _cache=(image,proof);return proof
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);meta=table_proof(image)
    # Always positive emission count: no credit for count-zero bypass.
    count=1+seed%3;n=1+seed//3%4
    emitter=bytearray((i*13+seed*17)&255 for i in range(0x288))
    put(emitter,5,0,1);put(emitter,0x70,TYPE);put(emitter,0x50,count)
    put(emitter,0x80,[0,1,2,255][seed%4],1);put(emitter,0x260,seed//8%2,1)
    for off,v in ((8,(seed%9-4)*1.25),(12,(seed%7-3)*.5),(0x10,.25),(0x14,-.75),(0x18,12.5),(0x44,.125),(0x48,.375),(0x4c,.625),(0x270,2.25),(0x274,-3.5)):put(emitter,off,fbits(v))
    put(emitter,0x90,0x10203040+seed)
    pool=bytearray((i*7+seed*13)&255 for i in range(4*0x280))
    for i in range(4):
        o=i*0x280;put(pool,o+0x23c,1+i);put(pool,o+0x40,[1,100,255,100][(seed+i)%4],1)
        if seed&1 and i==seed%n:put(pool,o+0x23c,0)
        for off in (0x80,0x98,0xb0,0xe8,0x1f8,0x200,0x208,0x210,0x218,0x220):put(pool,o+off,0,8)
    app=bytearray(0x1048);put(app,0xa08,LOGIC,8)
    logic=bytearray(0x100);put(logic,0xf8,WORLD,8)
    world=bytearray(0x200);put(world,0xf8,n);put(world,0x110,POOL,8)
    regions={gs.OBJ:bytes(emitter),POOL:bytes(pool),gs.APP:bytes(app),LOGIC:bytes(logic),WORLD:bytes(world),bias+gs.GOT:struct.pack("<Q",bias+binding["target_va"]),bias+binding["target_va"]:struct.pack("<Q",gs.APP)}
    expected={at:bytearray(b) for at,b in regions.items()}
    rd=set();wr=set();extra={};closure={};slots={};bindings={}
    def read(at,o,nbyte=4):rd.update(span(at+o,nbyte));return get(expected[at],o,nbyte)
    def write(at,o,v,nbyte=4):put(expected[at],o,v,nbyte);wr.update(span(at+o,nbyte))
    def literal(at,nbyte):
        b=image.immutable(at,nbyte);assert b is not None
        extra[bias+at]=b;return int.from_bytes(b,"little")
    def stub(plt,target):
        rec=mc.STUBS[plt];assert rec["kind"]=="defined_plt" and rec["target_va"]==target
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        size,=set(n for n,_ in mc.IMAGE_SYMBOLS[1][target]);assert 4<=size<=4096 and target+size<=mc.NEXT_START.get(target,target+size)
        closure[target]=image.file_bytes(target,size)
    for plt,target in ((0x966850,0xbe8824),(0x9252e0,0xb330cc),(0x963480,0xbad9d4),(0x945760,0xfbb420),(0x95afc0,0xfbb06c)):stub(plt,target)
    # Proven GetGameLogic accesses the same initialized singleton.
    read(bias+gs.GOT,0,8);read(bias+binding["target_va"],0,8);read(gs.APP,0xa08,8);read(LOGIC,0xf8,8)
    read(gs.OBJ,0x50);default=literal(0x180e018,8);alpha=literal(0x17f4298,8)
    literal(TABLE+(TYPE-1)*4,4)
    selected=[]
    for i in range(count):
        flip=read(gs.OBJ,0x80,1);write(gs.OBJ,0x80,flip^1,1)
        read(gs.OBJ,0x70);px=read(gs.OBJ,8);py=read(gs.OBJ,12);dur=read(gs.OBJ,0x18)
        read(WORLD,0xf8);read(WORLD,0x110,8);minimum=9999;s=-1
        for j in range(n):
            o=j*0x280
            if not read(POOL,o+0x23c):s=j;break
            p=read(POOL,o+0x40,1)
            if p<minimum:minimum=p;s=j
        assert s>=0;selected.append(s);o=s*0x280
        def w(off,v,nbyte=4):write(POOL,o+off,v,nbyte)
        def reset():
            for off,nbyte in pv.ZEROS:w(off,0,nbyte)
            for off,num in pv.ONES:w(off,int.from_bytes(struct.pack("<I",0x3f800000)*num,"little"),num*4)
            w(0x14c,2);w(0xd4,1,1);w(0x174,1);w(0x1e4,default,8)
            read(POOL,o+0x1f8,16);read(POOL,o+0x210,16);w(0x200,0,8);w(0x218,0,8)
            for off,nbyte in pv.LAST:w(off,0,nbyte)
            w(0x250,1)
        for off,v in ((0x23c,TYPE),(0xc,px),(0x10,py),(0x1c,dur),(0x20,0),(0x38,0)):w(off,v)
        w(0x60,0,8);w(0x40,100,1);w(0x14,0,8)
        reset()
        read(WORLD,0x110,8);reset()
        read(gs.OBJ,0x70);w(0x23c,TYPE)
        x=f(fval(read(gs.OBJ,8))+fval(read(gs.OBJ,0x10)));y=f(fval(read(gs.OBJ,12))+fval(read(gs.OBJ,0x14)))
        w(0x180,fbits(x));w(0x184,fbits(y))
        for j in range(3):w(0x11c+j*4,read(gs.OBJ,0x44+j*4))
        w(0x2c,0)
        y=f(y-16.);w(0x17c,0x3e800000);w(0xd8,0x3f8000003f800000,8);w(0x10c,1,1);w(0x1d1,1,1)
        w(0x184,fbits(y));w(0x100,alpha,8);w(0x188,fbits(x));w(0x18c,fbits(y));w(0x3c,read(gs.OBJ,0x90))
        if read(gs.OBJ,0x260,1):w(0x6c,read(gs.OBJ,0x270));w(0x70,read(gs.OBJ,0x274))
        read(gs.OBJ,0x50)
    assert not read(gs.OBJ,5,1)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(root,raw,seed,[gs.OBJ],regions,rd,rd,wr,wr,extra,closure,slots,qargs={})
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    assert imm==sorted((at-bias+j,v) for at,b in extra.items() for j,v in enumerate(b)) and tls==list(range(0x28,0x30))
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];switches=0
    assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if pc==0xf22cf4:assert owner==root and nxt==TARGET;switches+=1
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links and switches==count and trace.count(0xbad9d4)==count and trace.count(0xfbb06c)==2*count
    offsets=(0x70,0x80,8,12,0x18,0x10,0x14,0x44,0x48,0x4c,0x90,0x260)
    def fields(b):return [get(b,o,1 if o in (0x80,0x260) else 4) for o in offsets]
    actual=bytes(u.mem_read(gs.OBJ,len(emitter)))
    vals=[root,seed,kind,count,n,default,alpha,get(emitter,0x270),get(emitter,0x274),*fields(emitter),*pool]
    result=[*fields(actual),*bytes(u.mem_read(POOL,len(pool)))]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,bindings=[bindings[v] for v in sorted(bindings)],switch_proof=meta,switches=switches,selected=selected,inputs=vals,result=result,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23675
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-emission-slices.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and inspected["emission_body_sha256"]==SHA
    assert inspected["emission_table_sha256"]==TABLE_SHA and inspected["emission_size"]==SIZE
    # Full-body identity is checked from the authorized ELF, not a
    # raw exported copy. The catalog verifier consumes exact words.
    inspection={ROOT:dict(va=ROOT,name=native[ROOT]["name"],size=SIZE,body_sha256=SHA,words=[f"{w:08x}" for w, in struct.iter_unpack("<I",image.file_bytes(ROOT,SIZE))])}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-emission-fixtures.txt").open("w") as f:
        f.write("gt403-particle-emission-v1\n")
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
            accepted.append(dict(**r,model="ParticleEmissionModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="positive 1-3 particle emission iterations, initialized bounded 1-4-slot ParticleV2 pool, exact type 477 original table arm, concrete position/color/alpha/lifetime and velocity override, no imports, allocation, RNG or special exit")
    (a.out/"particle-emission-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
