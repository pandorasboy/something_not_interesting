#!/usr/bin/env python3
"""Exact initialized in-capacity shared_ptr vector assignment and paint colors.
No allocation, terminal release, logging, or arbitrary callbacks.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_ownership as po
CASES=32
CATALOG=16557502297
INSPECTION=16552270995
ROOTS={0xe2e440:("AssignCurveVectorInCapacity",0),0xe2e964:("AssignAnimationVectorInCapacity",1),0xfb7408:("PaintballColor",2)}
SRC=0x700100
D=0x800100
S=0x900100
CTRLS=(0xa00100,0xb00100,0xc00100)
TABLE=0x180d280
TARGETS=(0xfb7434,0xfb7464,0xfb7474,0xfb7484,0xfb7494,0xfb74a4,0xfb74b4,0xfb74c4)
COLORS=(0x171bef00,0x27e8ff00,0x1ead4200,0x8bab1e00,0xff782d00,0xff4ba900,0x27272700,0xe6ffc100)
span,put,get=gs.span,gs.put,gs.get
def table_proof(image):
    t=image.immutable(TABLE,60);assert t is not None
    targets=[TABLE+i for i, in struct.iter_unpack("<i",t)]
    assert targets[::2]==list(TARGETS) and targets[1::2]==[0xfb7444]*7
    assert struct.unpack("<I",image.file_bytes(0xfb7430,4))[0]==0xd61f0120
    return dict(table=TABLE,hex=t.hex(),targets=targets,sha256=hashlib.sha256(t).hexdigest())
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    if kind==2:
        proof=table_proof(image);k=seed%8;id=0xd96+2*k;alpha=[0,1,2,255][seed//8]
        at=TABLE+8*k;blob=image.immutable(at,4);assert blob is not None
        u,trace,fpsr,reads,writes,imm,tls,slots=mc.execute(root,raw,seed,[id,alpha],{},set(),set(),set(),set(),{bias+at:blob},{},{},qargs={})
        want=(COLORS[k] if alpha&1 else 0) if k==7 else COLORS[k]|(0 if alpha&1 else 255)
        got=u.reg_read(mc.ac.UC_ARM64_REG_X0)&gs.MASK
        assert got==want and fpsr==0 and not tls and not slots
        assert imm==[(at+i,v) for i,v in enumerate(blob)]
        for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
            w,=struct.unpack_from("<I",raw,pc-root)
            if pc==0xfb7430:assert nxt==TARGETS[k]
            elif w==0xd65f03c0:assert nxt==mc.STOP-bias
            else:
                op=mc.lift.decode(w)
                if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
                else:assert nxt==pc+4
        vals=[root,seed,kind,id,alpha]
        return vals+[got],dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,bindings=[],switch_proof=proof,inputs=vals,result=[got])
    n=[0,1,2,3,4,4,1,3][seed%8];size=[0,3,1,3,4,0,4,2][seed%8]
    cap=max(n,size,1) if seed%4 else 4
    self=seed//8==3
    if self:size=n
    counts=[32+seed,64+seed,128+seed];dst=bytearray(64);src=bytearray(64)
    for i in range(4):
        for b,k in ((dst,(seed+i)%4),(src,(seed//2+i*3)%4)):
            put(b,i*16,0x1234567800+seed*17+i*256+(0 if b is dst else 0x10000),8)
            put(b,i*16+8,CTRLS[k-1] if k else 0,8)
    if self:src=bytearray(dst)
    ob=struct.pack("<3Q",D,D+n*16,D+cap*16);s=struct.pack("<3Q",S,S+size*16,S+64)
    regions={gs.OBJ:ob,SRC:s,D:bytes(dst),S:bytes(src)}
    for i,c in enumerate(CTRLS):
        b=bytearray((j*7+seed+i)&255 for j in range(32));put(b,8,counts[i]);put(b,12,7);regions[c]=bytes(b)
    expected={at:bytearray(b) for at,b in regions.items()};rd=set();wr=set()
    def read(at,o,nbyte):rd.update(span(at+o,nbyte));return get(expected[at],o,nbyte)
    def write(at,o,v,nbyte):put(expected[at],o,v,nbyte);wr.update(span(at+o,nbyte))
    def change(c,inc):
        if c:
            old=read(c,8,4);assert inc or old>1;write(c,8,old+(1 if inc else -1),4)
    if not self:
        read(SRC,0,16);read(gs.OBJ,0,24)
        if n or size:
            at=bias+po.GOT;regions[at]=struct.pack("<Q",bias+0x25000000 if seed&1 else 0);expected[at]=bytearray(regions[at]);read(at,0,8)
        for i in range(size):
            o=i*16
            write(D,o,read(S,o,8),8);new=read(S,o+8,8)
            if i>=n:write(D,o+8,new,8);change(new,True)
            else:
                old=read(D,o+8,8)
                if old!=new:change(new,True);change(old,False);write(D,o+8,new,8)
        for i in range(size,n):change(read(D,i*16+8,8),False)
        write(gs.OBJ,8,D+size*16,8)
    u,trace,fpsr,reads,writes,imm,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ,gs.OBJ if self else SRC],regions,rd,rd,wr,wr,qargs={})
    assert not imm and not tls and not slots and fpsr==0
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==gs.OBJ
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    result=[(get(bytes(u.mem_read(gs.OBJ,24)),8,8)-D)//16,*[get(bytes(u.mem_read(c+8,4)),0) for c in CTRLS],*struct.unpack("<8Q",bytes(u.mem_read(D,64)))]
    vals=[root,seed,kind,n,size,cap,int(self),*CTRLS,*counts,*struct.unpack("<8Q",dst),*struct.unpack("<8Q",src)]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slots,selector=po.selector_proof(image),inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23678
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-vector-fixtures.txt").open("w") as f:
        f.write("gt403-particle-vector-v1\n")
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
            accepted.append(dict(**r,model="ParticleVectorModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded nonterminal initialized shared_ptr vectors with sufficient capacity, self assignment, growth/shrink and aliased controls, exact valid paintball color table arms; no allocation or logging")
    (a.out/"particle-vector-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
