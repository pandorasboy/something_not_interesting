#!/usr/bin/env python3
"""Two byte-vector fill initializers, bounded already-reserved storage.
No allocator execution, real heap, exception handling or native ABI claim."""
import argparse,csv,hashlib,json,pathlib,struct
from tracked_job_avatar_inspection import Image,lift,df
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac

ROOTS=(0x15badb0,0x15c334c)
INSPECTION_SHA="c2436d1ad47691eda481a25489ca72ffc3832bd2ac1bf249d1915615d3c90fad"
INVENTORY_SHA="45e0f2062c875f20eabf8abefd94350cf384b710fb2596235ded31ff3cc720e0"
SUMMARY_SHA="73f5f38f473721bd3605f36ce454c42d1e776645e43a835c85d3ec9094c17b14"
OBJ=0x800100
VALUE=0x900100
BUF=0xa00100
STACK=0xb00000
SP=STACK+0x8000
STOP=0xc00000
MASK=(1<<64)-1
DEAD={0x160cd04:{108:"__cxa_end_catch",116:"_Unwind_Resume",120:"__cxa_begin_catch",136:"_ZSt8_Destroy",140:"__cxa_rethrow"}}

def digest(b):return hashlib.sha256(b).hexdigest()
def pinned(p,sha):
    b=p.read_bytes()
    assert digest(b)==sha,p
    return b
def span(p,n):return set(range(p,p+n))
def put(b,o,x):b[o:o+8]=x.to_bytes(8,"little")
def derive(data,inspection,native):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};out={}
    for root in ROOTS:
        assert root in inspection["roots"]
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        bodies={};bindings={};calls={};excluded=[];visiting=set()
        def visit(v,depth):
            assert depth<=12 and v not in visiting
            if v in bodies:return
            assert len(bodies)<64
            size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
            raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
            assert name.startswith(("std::","void std::","unsigned char* std::","__gnu_cxx::","void __gnu_cxx::","ubiservices::","void ubiservices::","operator new","unsigned char* __gnu_cxx::")) or any(a.startswith(("_ZSt","_ZNSt","_ZN9__gnu_cxx","_ZN11ubiservices","_ZnwmPv")) for a in aliases),name
            if v in saved:
                r=saved[v];assert r["size"]==size and r["body_sha256"]==digest(raw) and r["aliases"]==aliases and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
            ins=list(dis.disasm(raw,v));assert len(ins)*4==size
            visiting.add(v)
            actual_dead={}
            for i,(w,) in enumerate(struct.iter_unpack("<I",raw)):
                off=i*4;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+size:continue
                rec=stubs.get(t);assert rec,(hex(v),off,hex(t))
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                if v in saved:
                    e,=[e for e in saved[v]["edges"] if e["offset"]==off];assert e["binding"]==rec
                if off in DEAD.get(v,{}):
                    assert rec["symbol"].startswith(DEAD[v][off])
                    actual_dead[off]=DEAD[v][off];excluded.append(dict(owner=v,offset=off,binding=rec));continue
                calls[pc]=t;bindings[t]=rec
                if rec["kind"]=="defined_plt":
                    target=rec["target_va"];assert rec["symbol"] in [a for _,a in symbols[target]]
                    visit(target,depth+1)
                else:
                    assert rec["kind"]=="import_plt" and rec["symbol"]=="memset",rec
            assert actual_dead==DEAD.get(v,{})
            visiting.remove(v);bodies[v]=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)])
        visit(root,0)
        assert len(bodies[root]["words"])==22
        edges={e["offset"]:e["binding"] for e in saved[root]["edges"]}
        assert set(edges)=={36,56}
        assert native[edges[36]["target_va"]]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
        out[root]=dict(root=root,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded=excluded)
    return out

def replay(d,seed):
    root=d["root"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,0,1,2,3,7,16,31)[mode];value=(0,255,1,128,127,254,37,93)[mode]
    begin=0 if mode==0 else BUF+16
    obj=bytearray((seed*19+i*7)&255 for i in range(48))
    put(obj,0,begin);put(obj,8,begin);put(obj,16,begin+n)
    payload=bytes((seed*13+i*11)&255 for i in range(80))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};imports={};trace=[];reads=set();writes=set();synthetic=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[]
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
        assert slots.get(r["slot_va"],target)==target
        slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
        if r["kind"]=="import_plt":body(target,["d65f03c0"]);imports[target]=r
    mem(OBJ,bytes(obj));mem(VALUE,bytes([value]));mem(BUF,payload);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate((OBJ,n,VALUE)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=span(OBJ,24)|span(VALUE,1)|span(begin,n);allowed_wr=span(OBJ+8,8)|span(begin,n)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            t=int(args[1:],0)
            assert pc==t
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":
            assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0))
            assert owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in imports:
                r=imports[pc];assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]
                a,b,c=(uc.reg_read(regs[i]) for i in range(3))
                assert a==begin and b&255==value and c==n and not events
                if n:uc.mem_write(a,bytes([value])*n);synthetic.update(span(a,n))
                events.append(dict(symbol=r["symbol"],args=[a,b,c],result=a))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],a)
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    # STOP is a mapped sentinel; execute until its hook validates final return.
    u.emu_start(bias+root,STOP+4,count=50000)
    assert not bad,bad
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert span(OBJ,8)|span(OBJ+16,8)<=reads and (not n or VALUE in reads)
    assert writes|synthetic==allowed_wr
    assert bytes(u.mem_read(VALUE,1))==bytes([value])
    final_obj=bytes(u.mem_read(OBJ,len(obj)));final_payload=bytes(u.mem_read(BUF,len(payload)))
    assert final_obj[:8]==obj[:8] and final_obj[16:]==obj[16:]
    assert final_payload[:16]==payload[:16] and final_payload[16+n:]==payload[16+n:]
    return dict(va=root,seed=seed,count=n,value=value,initial_object=obj.hex(),initial_payload=payload.hex(),final_object=final_obj.hex(),final_payload=final_payload.hex(),reads=sorted(reads),writes=sorted(writes),synthetic_writes=sorted(synthetic),slot_reads=sorted(slot_reads),events=events,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    inspection=json.loads(pinned(a.inspection,INSPECTION_SHA))
    assert inspection["elf_sha256"]==lift.SHA and len(inspection["roots"])==41 and inspection["coverage_credit"]==0
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29037
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models=derive(data,inspection,native);cases=[];a.out.mkdir()
    for v,d in sorted(models.items()):
        for seed in range(16):cases.append(replay(d,seed))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain="bounded reserved byte storage; no allocation, unwind, ABI or actual libc claim")
    (a.out/"vector_byte_fill_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"vector_byte_fill_fixtures.txt").open("w") as f:
        for c in cases:print(*(c[k] for k in ("va","seed","count","value","initial_object","initial_payload","final_object","final_payload")),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
