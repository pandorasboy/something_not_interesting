#!/usr/bin/env python3
"""Bounded actual emitter initialization and all three successful AddEmitter paths.
Exact 1395-entry immutable switch table; explicitly selected 28 real type IDs
in 14 simple branch configurations, plus out-of-range cases. No allocation,
randomness, emission, arbitrary callback, or claim for remaining switch arms.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
CASES=32
CATALOG=16548351307
INSPECTION=16549136148
TABLE_ARTIFACT=16550830592
ROOTS={0xf1bd18:("InitBoundedTypes",0),0xbada64:("AddEmitterWithColorOffset",1),0xbadba0:("AddEmitter",2),0xbadc68:("AddEmitterHandle",3)}
INIT=0xf1bd18
TABLE=0x180a5ec
TARGETS=(0xf1be20,0xf1be30,0xf1be40,0xf1be74,0xf1be84,0xf1bea0,0xf1beb0,0xf1becc,0xf1bee4,0xf1bf24,0xf1bf30,0xf1bf48,0xf1bf7c,0xf1bf8c)
TYPES=(43,1278,534,1391,8,1287,44,529,64,1274,11,1230,772,1385,775,1389,626,1171,725,1298,684,1309,352,360,478,757,76,867,0,1396,0xffffffff,0x80000000)
POOL=0x700100
POS=0x800100
OFFSET=0x900100
COLOR=0xa00100
HANDLE=0xb00100
LOGIC=0xc00100
WORLD=0xd00100
STRIDE=0x288
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def f(v):return fval(fbits(v))
def signed(v):return v if v<0x80000000 else v-(1<<32)
_cache=None
def table_proof(image):
    global _cache
    if _cache is not None and _cache[0] is image:return _cache[1]
    raw=image.file_bytes(INIT,14868);assert hashlib.sha256(raw).hexdigest()=="b0eff9da1c38b292614bc426879c8f9d6f6a4e3c2be796773bf8400f5bc60945"
    b=image.immutable(TABLE,1395*4);assert b is not None and hashlib.sha256(b).hexdigest()=="ae2729975f0f18620c1e624d732729e444fdc8c42f32f6dde008b1a58ba63e40"
    values=[TABLE+i for i, in struct.iter_unpack("<i",b)];assert all(INIT<=v<INIT+14868 and v%4==0 for v in values)
    assert all(values[t-1]==TARGETS[i//2] for i,t in enumerate(TYPES[:28]))
    assert struct.unpack("<I",image.file_bytes(0xf1be1c,4))[0]==0xd61f0180
    p=dict(sha256=hashlib.sha256(b).hexdigest(),count=len(values),pairs=[(t,values[t-1]) for t in TYPES[:28]],classification="exact_immutable_signed_relative_switch_selected_original_arms")
    _cache=(image,p);return p
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);meta=table_proof(image)
    typ=TYPES[seed];profile=seed//2 if seed<28 else 14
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
    mode=seed%8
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
    selected=index;ret=0
    if kind==0:
        read(POS,8);init(index,pos,duration,loop);args=[POOL+index*STRIDE,typ,POS,loop]
    else:
        read(gs.OBJ+0x20,8);selected=MASK;minv=9999
        if kind==1:read(POS,8)
        if kind==3:read(HANDLE+8,4)
        for i in range(32):
            off=i*STRIDE;read(POOL+off+4,1)
            if not pool[off+4]:selected=i;break
            read(POOL+off+0x1c,4);pri=signed(get(pool,off+0x1c))
            if pri<minv:minv=pri;selected=i
        if selected!=MASK:
            if kind==2:read(POS,8)
            stub(0x933740,INIT)
            init(selected,[0,0] if kind==3 else pos,0 if kind==3 else duration,0 if kind==3 else loop)
            o=selected*STRIDE
            if kind==1:
                read(gs.OBJ+0x20,8);read(OFFSET,8);read(POOL+o+0x10,8);read(COLOR,12);literal(0x17e37e0,divisor)
                for j in range(2):write(POOL,o+0x10+j*4,fbits(f(fval(get(expected[POOL],o+0x10+j*4))+fval(offset[j]))))
                for j in range(3):write(POOL,o+0x44+j*4,fbits(f(fval(color[j])/255.)))
            if kind==3:read(gs.OBJ+0x20,8);read(POOL+o,4);write(HANDLE,4,get(expected[POOL],o))
        if kind==3:write(HANDLE,0,selected);args=[gs.OBJ,HANDLE]
        else:
            args=[gs.OBJ,typ,POS,loop,COLOR,0,OFFSET];ret=selected
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(root,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={0:duration})
    assert tls==(list(range(0x28,0x30)) if kind else [])
    assert imm==sorted((at-bias+j,v) for at,b in extra.items() for j,v in enumerate(b))
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    if kind in (1,2):assert u.reg_read(mc.ac.UC_ARM64_REG_X0)&MASK==ret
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

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23665
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-destruction-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==10
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-init-fixtures.txt").open("w") as f:
        f.write("gt403-particle-init-v1\n")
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
            accepted.append(dict(**r,model="ParticleInitModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="exact 28 real particle type IDs mapped to 14 original simple switch arms, default out-of-range paths, first inactive/lowest signed priority/tie/saturated pools, actual successful initialization with optional color/offset or handle, no allocation or emission")
    (a.out/"particle-init-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
