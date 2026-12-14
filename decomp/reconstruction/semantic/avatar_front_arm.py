#!/usr/bin/env python3
"""Rotated front-arm long-item hand spot: original 40-byte adapter and full
CalulateHandPosV2 closure. Finite binary32, exact immutable literals,
explicit dead stack lanes and synthetic host trigonometric import results.
No Android libm, complete layout, or additional dependency coverage claim."""
import argparse,math,struct,traceback
from avatar_hand_rotation import *
import frontier185b as frontier
ROOT=0xe2d0fc
HAND=0x10e3d10
BASE=0x1100100
OFFSET=0x1200100
SCALE=0x1300100
OUT=0x1400100
CASES=32

def derive(data,current,prior,inspection):
    assert digest(data)==lift.SHA and inspection["elf_sha256"]==lift.SHA and inspection["coverage_credit"]==0
    assert frontier.eligible(current,prior,ROOT)
    assert current[HAND]["semantic_model"]=="GameStorageModel::CalulateHandPosV2Unrotated"
    image,text,symbols=rb.sd.setup(data)
    rows={r["va"]:r for r in inspection["bodies"]};raw={}
    for v,size in ((ROOT,40),(HAND,388)):
        r=rows[v]
        assert r["size"]==size and current[v]["name"]==r["name"] and {n for n,_ in symbols[v]}=={size}
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        assert digest(b)==r["body_sha256"] and words(b)==r["words"] and sorted(a for _,a in symbols[v])==r["aliases"] and not r["indirect"]
    def binding(v,off,kind,symbol):
        e,=[e for e in rows[v]["edges"] if e["offset"]==off];r=e["binding"]
        w,=struct.unpack_from("<I",raw[v],off)
        assert w&0x7c000000==0x14000000 and v+off+4*lift.sign_value(w&0x3ffffff,26)==e["target"]==r["branch_va"]
        assert r==mc.STUBS[e["target"]] and r["kind"]==kind and r["symbol"]==symbol
        assert e["kind"]==("call" if w&0x80000000 else "tail")
        stub=image.file_bytes(r["branch_va"],16);assert words(stub)==r["words"];raw[r["branch_va"]]=stub
        return r
    imports=[binding(HAND,off,"import_plt",name) for off,name in ((224,"cosf"),(236,"sinf"),(316,"cosf"),(328,"sinf"))]
    assert imports[0]==imports[2] and imports[1]==imports[3] and {e["offset"] for e in rows[HAND]["edges"]}=={224,236,316,328}
    tail=binding(ROOT,36,"defined_plt","_ZN16AvatarRenderData17CalulateHandPosV2ERK7CL_Vec2IfES3_bfS3_bffbff")
    assert tail["target_va"]==HAND and tail["symbol"] in rows[HAND]["aliases"] and len(rows[ROOT]["edges"])==1
    literals={a:image.immutable(a,4) for a in LITERALS}
    assert all(len(b)==4 and math.isfinite(struct.unpack("<f",b)[0]) for b in literals.values())
    d=dict(tail=tail,imports=imports,literals={str(a):list(b) for a,b in literals.items()},dependency_sha256=digest(raw[HAND]))
    return d,rows,raw,literals

def fixture(va,d,seed,raw,literals):
    bias=0x40000000+((seed&1)<<32);i=seed//2
    flag=(i//2)&1;angle=(-721.,-360.,-181.,-90.,-1.,0.,45.,90.,179.,180.,359.,360.,721.,-180.,-359.,12.5)[i]
    base=(float(i-7)*0.5,float((i*3)%11-5)*0.25)
    offset=(float((i*5)%13-6)*0.25,float((i*7)%17-8)*0.5)
    scale=(0.,1.,-1.,0.5,2.,-0.25,1.5,4.)[i%8],(1.,0.,-2.,0.25,0.5,2.,-1.,1.5)[i%8]
    regions={BASE:struct.pack("<2f",*base),OFFSET:struct.pack("<2f",*offset),SCALE:struct.pack("<2f",*scale),OUT:bytes((seed*11+k*17)&255 for k in range(16))}
    rd=span(BASE,8)|span(OFFSET,8)|span(SCALE,8)
    wr=span(OUT,8)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};edges={}
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def addbody(p):
        if p in owners:return
        b=raw[p];mem(bias+p,b)
        for k,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=p+4*k;assert pc not in code
            code[pc]=w;owners[pc]=p
    addbody(va);addbody(HAND)
    target_map={}
    for n,rec in enumerate(d["imports"][:2]):
        at=0xe000100+n*0x1000
        target_map[at-bias]=(n,rec)
        mem(at,b"\xc0\x03\x5f\xd6")
    for own,off,rec in [(va,36,d["tail"])]+[(HAND,o,r) for o,r in zip((224,236,316,328),d["imports"])]:
        p=rec["branch_va"];addbody(p);bindings[p]=rec;edges[own+off]=p
        target=rec["target_va"] if rec["kind"]=="defined_plt" else next(t for t,(_,r) in target_map.items() if r==rec)
        assert slots.get(rec["slot_va"],target)==target
        slots[rec["slot_va"]]=target;mem(bias+rec["slot_va"],(bias+target).to_bytes(8,"little"))
    for p,b in literals.items():mem(bias+p,b)
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    # Original STR D0 followed by LDP/LDR Q reads the unwritten upper
    # half of two stack spill slots. The subsequent lane-1 insertion and
    # 2S arithmetic discard those bits. Explicitly initialize only these
    # 16 bytes with seed-dependent data, and allow reads at their exact PCs.
    scratch={SP-0x90+8:bytes((seed*29+k*13)&255 for k in range(8)),
             SP-0x90+0x18:bytes((seed*31+k*17)&255 for k in range(8))}
    for p,b in scratch.items():u.mem_write(p,b)
    scratch_reads=set()
    regs=[getattr(ac,f"UC_ARM64_REG_X{k}") for k in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={k:0x1234000000000000+seed*32+k for k in range(19,30)}
    for k,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+k)
    for k,x in saved.items():u.reg_write(regs[k],x)
    u.reg_write(regs[0],BASE);u.reg_write(regs[1],OFFSET);u.reg_write(regs[2],SCALE);u.reg_write(regs[3],flag);u.reg_write(regs[8],OUT)
    qregs=[getattr(ac,f"UC_ARM64_REG_Q{k}") for k in range(32)]
    for k in range(32):u.reg_write(qregs[k],0x123456789abcdef0+k+seed)
    u.reg_write(qregs[0],bits(angle))
    qsaved={k:u.reg_read(qregs[k])&((1<<64)-1) for k in range(8,16)}
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    immutable=set().union(*(span(bias+p,4) for p in literals));immutable_reads=set()
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:
                permitted={HAND+240:span(SP-0x90+8,8),HAND+332:span(SP-0x90+0x18,8)}.get(last[0],set())
                missing=s-stack_written
                if not missing<=permitted:return fail(("uninitialized_stack",at,n))
                scratch_reads.update(missing)
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=immutable:immutable_reads.update(s)
        elif s<=(wr if k==UC_MEM_WRITE else rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:return fail(("unexpected_original_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or (pc not in code and pc not in target_map):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                destpc=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=destpc or (w&0x80000000 and edges.get(prev)!=destpc):return fail(("direct_branch",prev,pc))
                if w&0x80000000:retlinks.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not retlinks or at!=retlinks.pop():return fail(("bad_return",prev,pc))
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_branch",prev,pc))
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        if pc in target_map:
            k,rec=target_map[pc];idx=len(actual)
            if idx>=4 or k!=idx%2:return fail(("import_order",pc,idx))
            off=(224,236,316,328)[idx]
            if trace[-4:]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("import_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+HAND+off+4:return fail(("import_lr",pc))
            x=uc.reg_read(qregs[0])&0xffffffff
            assert math.isfinite(val(x))
            result=bits((math.sin if k else math.cos)(val(x)))
            actual.append([k,x,result])
            for j in range(19):uc.reg_write(regs[j],0x6a000000+seed*32+j)
            for j in (*range(8),*range(16,32)):uc.reg_write(qregs[j],0x6b000000+seed*32+j)
            uc.reg_write(qregs[0],result)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==HAND:
            assert [uc.reg_read(regs[k]) for k in (0,1,2,3,4,5,8)]==[BASE,OFFSET,flag,SCALE,1,1,OUT]
            args=(angle,8.,0.,-7.,-14.)
            assert [uc.reg_read(qregs[k])&0xffffffff for k in range(5)]==[bits(x) for x in args]
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(5):
        resume[0]=None;u.emu_start(at,STOP,count=16384)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and len(actual)==4 and retlinks==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[k])==x for k,x in saved.items())
    assert all(u.reg_read(qregs[k])&((1<<64)-1)==x for k,x in qsaved.items())
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and fpsr in (0,16)
    assert slot_reads==allowed_slots and reads==rd and writes==wr and immutable_reads==immutable
    assert scratch_reads==set().union(*(span(p,8) for p in scratch))
    assert trace.count(HAND)==1
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items() if p!=OUT)
    assert bytes(u.mem_read(OUT+8,8))==regions[OUT][8:]
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    vals=[va,seed,flag,*map(bits,(angle,*base,*offset,*scale)),*[int.from_bytes(literals[p],"little") for p in LITERALS]]
    out=[*struct.unpack("<2I",bytes(u.mem_read(OUT,8))),len(actual),*[x for e in actual for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),immutable_reads=sorted(immutable_reads),slot_reads=sorted(slot_reads),events=actual,initialized_dead_stack={str(p):list(b) for p,b in scratch.items()},dead_stack_reads=sorted(scratch_reads),fpsr=fpsr,inputs=vals,result=out)


def generate(a):
    current,_,prior,inspection=frontier.load(a.catalog,a.rank,a.delta,a.game)
    d,rows,raw,literals=derive(a.elf.read_bytes(),current,prior,inspection)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar_front_arm_fixtures.txt").open("w") as f:
        f.write("gt403-avatar-front-arm-v1\n")
        try:
            cases=[fixture(ROOT,d,seed,raw,literals) for seed in range(CASES)]
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=ROOT,name=rows[ROOT]["name"],size=len(raw[ROOT]),body_sha256=digest(raw[ROOT]),words=words(raw[ROOT]),descriptor=d,model="AvatarFrontArmModel::Calculate",native_cases=CASES,case_evidence=[e for _,e in cases]))
        except Exception:
            rejected.append(dict(va=ROOT,diagnostic=traceback.format_exc()))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.frontier.CATALOG,source_delta_artifact=frontier.DELTA,inspection_artifact=frontier.GAME,coverage_credit=0,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"avatar_front_arm_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==1 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
