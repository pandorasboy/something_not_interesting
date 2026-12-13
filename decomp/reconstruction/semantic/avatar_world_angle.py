#!/usr/bin/env python3
"""AvatarRenderObject world angle, bounded finite nonzero matrix column.
Original normalization/length and final FP arithmetic, synthetic host
atan2f response. No exceptional FP, Android libm, or complete class ABI."""
import argparse,csv,json,pathlib,struct,math
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,
    INVENTORY_SHA,SUMMARY_SHA,OBJ,STACK,SP,STOP,MASK)

ROOT=0xfcf9a0
LENGTH=0xa01494
TRACKED_SHA="0cd50c7747502d1d2842521d94760be8a5dd51ca0b3ea89bd54c758ddd7542ed"
GAME_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"
LITERALS=(0x17e158c,0x17e1588)
TLS=0xd00100
PAIRS=((3.,4.),(-5.,12.),(5.,-12.),(-8.,-15.),(0.,2.),(-0.,2.),(0.,-9.),(-0.,-9.),
       (6.,0.),(-6.,-0.),(1.,1.),(-1.,1.),(0.5,-0.75),(1.25,2.5),(-2.75,4.125),(20.,-21.))
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def val(x):return struct.unpack("<f",struct.pack("<I",x))[0]

def derive(data,current,tracked,game):
    assert digest(data)==lift.SHA and tracked["elf_sha256"]==game["elf_sha256"]==lift.SHA
    assert tracked["coverage_credit"]==game["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in game["bodies"]};other={r["va"]:r for r in tracked["bodies"]}
    assert current[ROOT]["defined_symbol"]=="1" and not current[ROOT]["machine_lift"] and not current[ROOT]["semantic_model"]
    assert current[LENGTH]["semantic_model"]=="VectorGeometryModel::length"
    bodies=[];bindings=[];calls=[];excluded=[]
    for v,extent in ((ROOT,140),(LENGTH,40)):
        r=saved[v];assert {n for n,_ in symbols[v]}=={extent} and r["size"]==extent and text[3]<=v<v+extent<=text[3]+text[5] and v+extent<=nxt.get(v,v+extent)
        raw=image.file_bytes(v,extent);aliases=sorted(a for _,a in symbols[v]);words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=current[v]["name"],size=extent,aliases=aliases,body_sha256=digest(raw),words=words)
        assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words")) and not r["indirect"]
        if v==ROOT:assert all(other[v][k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
        assert len(list(dis.disasm(raw,v)))*4==extent
        es={e["offset"]:e for e in r["edges"]}
        assert set(es)==({52,76,136} if v==ROOT else {36})
        for i,word in enumerate(words):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+extent:continue
            e=es[off];rec=stubs.get(t)
            assert rec and rec==e["binding"] and e["target"]==t
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            if v==LENGTH or off==136:
                assert rec["kind"]=="import_plt" and rec["symbol"]==("sqrtf" if v==LENGTH else "__stack_chk_fail")
                excluded.append(dict(owner=v,offset=off,binding=rec));continue
            if off==52:
                assert rec["kind"]=="defined_plt" and rec["target_va"]==LENGTH and rec["symbol"] in [a for _,a in symbols[LENGTH]]
            else:assert off==76 and rec["kind"]=="import_plt" and rec["symbol"]=="atan2f"
            bindings.append(rec);calls.append((pc,t))
        bodies.append(b)
    r=saved[ROOT]
    assert [r["asm"][i//4] for i in (96,100,104,108)]==[
        dict(offset=96,mnemonic="adrp",operands="x8, #0x17e1000"),
        dict(offset=100,mnemonic="ldr",operands="s1, [x8, #0x58c]"),
        dict(offset=104,mnemonic="adrp",operands="x8, #0x17e1000"),
        dict(offset=108,mnemonic="ldr",operands="s2, [x8, #0x588]")]
    literals={p:image.immutable(p,4) for p in LITERALS}
    assert all(len(b)==4 and math.isfinite(struct.unpack("<f",b)[0]) for b in literals.values())
    assert struct.unpack("<f",literals[LITERALS[1]])[0]!=0
    return dict(root=ROOT,bodies=bodies,bindings=bindings,calls=calls,excluded=excluded,
                literals={str(p):b.hex() for p,b in literals.items()})

def replay(d,seed):
    bias=0x40000000+((seed&1)<<32);y,x=PAIRS[seed//2]
    matrix=bytearray((seed*19+i*7)&255 for i in range(48))
    matrix[4:8]=struct.pack("<f",y);matrix[16:20]=struct.pack("<f",x)
    guard=0x8e12340000000000+seed*17
    tls=bytearray((seed*13+i*11)&255 for i in range(64));tls[0x28:0x30]=guard.to_bytes(8,"little")
    literals={int(p):bytes.fromhex(b) for p,b in d["literals"].items()}
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};imports={};trace=[];reads=set();immutable_reads=set();tls_reads=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[];resume=[None]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for i in dis.disasm(raw,v):
            assert i.address not in code
            code[i.address]=(i.mnemonic,i.op_str);owners[i.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"])
        target=r["target_va"] if r["kind"]=="defined_plt" else 0x23000000+v
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
        if r["kind"]=="import_plt":body(target,["d65f03c0"]);imports[target]=r
    for p,b in literals.items():mem(bias+p,b)
    for p,b in ((OBJ,bytes(matrix)),(TLS,bytes(tls))):mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    qregs=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,reg_value in saved.items():u.reg_write(regs[i],reg_value)
    for i,r in enumerate(qregs):u.reg_write(r,0x123456789abcdef0+i+seed)
    qsaved={i:u.reg_read(qregs[i])&MASK for i in range(8,16)}
    u.reg_write(regs[0],OBJ);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_TPIDR_EL0,TLS)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    rd=span(OBJ+4,4)|span(OBJ+16,4);tls_set=span(TLS+0x28,8)
    immutable=set().union(*(span(bias+p,4) for p in literals))
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val_,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=immutable:immutable_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=tls_set:tls_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]],("plt_branch",hex(prev),hex(pc),rec)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            assert pc not in {e["owner"]+e["offset"] for e in d["excluded"]}
            if pc in imports:
                r=imports[pc];assert not events and r["symbol"]=="atan2f"
                assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]==bias+ROOT+80
                a,b=(uc.reg_read(qregs[i])&0xffffffff for i in range(2))
                assert math.isfinite(val(a)) and math.isfinite(val(b)) and (val(a)!=0 or val(b)!=0)
                c=bits(math.atan2(val(a),val(b)))
                events.append(dict(symbol=r["symbol"],args=[a,b],result=c))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                for i in (*range(8),*range(16,32)):uc.reg_write(qregs[i],0x6b000000+seed*32+i)
                uc.reg_write(qregs[0],c)
                resume[0]=links.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
            if pc==LENGTH:
                ptr=uc.reg_read(regs[0]);assert ptr==SP-0x30,("length_pointer",hex(ptr),hex(SP-0x30),seed)
                actual=bytes(uc.mem_read(ptr,8));want=struct.pack("<2f",y,x)
                assert actual==want,("length_input",actual.hex(),want.hex(),seed)
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+ROOT
    for _ in range(2):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(seed,bad,trace[-16:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert len(events)==1 and trace.count(LENGTH)==1 and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all((u.reg_read(qregs[i])&MASK)==v for i,v in qsaved.items())
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and fpsr in (0,16)
    assert reads==rd and tls_reads==tls_set and immutable_reads==immutable and slot_reads==slot_bytes
    for p,b in ((OBJ,bytes(matrix)),(TLS,bytes(tls))):
        assert bytes(u.mem_read(p,len(b)))==b
        assert bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16
    result=u.reg_read(qregs[0])&0xffffffff
    ev=events[0]
    inputs=[ROOT,seed,bits(y),bits(x),*[int.from_bytes(literals[p],"little") for p in LITERALS]]
    output=[*ev["args"],ev["result"],result]
    return dict(va=ROOT,seed=seed,inputs=inputs,result=output,reads=sorted(reads),immutable_reads=sorted(immutable_reads),tls_reads=sorted(tls_reads),slot_reads=sorted(slot_reads),events=events,trace=trace,fpsr=fpsr)

def generate(a):
    data=a.elf.read_bytes()
    tracked=json.loads(pinned(a.tracked/"tracked-job-avatar-inspection.json",TRACKED_SHA))
    game=json.loads(pinned(a.game/"game-render-state-inspection.json",GAME_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29037
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    model=derive(data,native,tracked,game);a.out.mkdir();cases=[replay(model,seed) for seed in range(32)]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,tracked_artifact=16671392390,game_artifact=16660023881,models=[model],cases=cases,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"avatar_world_angle_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"avatar_world_angle_fixtures.txt").open("w") as f:
        for c in cases:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    print("1 root, 32 native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","tracked","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
