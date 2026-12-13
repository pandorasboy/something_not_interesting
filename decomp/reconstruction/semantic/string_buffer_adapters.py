#!/usr/bin/env python3
"""Bounded standard character-buffer copy/move/fill adapters.
Exact original control and scalar paths, explicit synthetic libc byte or
wide-code-unit operations. Not a complete basic_string or libc implementation."""
import argparse,csv,json,pathlib,struct
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,
    INSPECTION_SHA,INVENTORY_SHA,SUMMARY_SHA,BUF,STACK,SP,STOP,MASK)

# Kind 0: nonoverlapping copy, 1: overlap-safe move, 2: string fill
# adapter, 3: char_traits range fill (returns destination).
ROOTS={0x15b5db4:(0,1),0x15c0520:(0,4),0x15bf9b0:(1,1),0x15c0580:(1,4),
       0x160803c:(2,1),0x16114e8:(2,4),0x14064d0:(3,1),0x1406658:(3,4)}
SCALAR={1:0x14063b8,4:0x14065b4}
COPY={1:0x1406494,4:0x1406628}
FILL={1:0x14064d0,4:0x1406658}

def derive(data,inspection,native):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};out={}
    for root,(kind,width) in ROOTS.items():
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        assert ("::_M_copy(" if kind==0 else "::_M_move(" if kind==1 else "::_M_assign(" if kind==2 else "::assign(") in row["name"]
        assert ("char_traits<char>" if width==1 else "char_traits<wchar_t>") in row["name"]
        bodies={};bindings={};calls={};visiting=set();root_edges={}
        def visit(v,depth):
            assert depth<=5 and v not in visiting
            if v in bodies:return
            size,={n for n,_ in symbols[v]};assert 4<=size<=512 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
            raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
            assert v==root or ("std::char_traits<" in name and ("char_traits<char>" if width==1 else "char_traits<wchar_t>") in name)
            words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
            b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
            if v in saved:
                r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
            assert len(list(dis.disasm(raw,v)))*4==size
            visiting.add(v)
            for i,word in enumerate(words):
                w=int(word,16);off=i*4;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+size:continue
                rec=stubs.get(t);assert rec,(hex(v),off,hex(t))
                assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
                if v in saved:
                    e,=[e for e in saved[v]["edges"] if e["offset"]==off];assert e["binding"]==rec
                calls[pc]=t;bindings[t]=rec
                if v==root:root_edges[off]=rec
                if rec["kind"]=="defined_plt":
                    target=rec["target_va"];assert rec["symbol"] in [a for _,a in symbols[target]]
                    visit(target,depth+1)
                else:
                    allowed=({0:("memcpy","wmemcpy"),1:("memmove","wmemmove"),2:("memset","wmemset"),3:("memset","wmemset")})[kind]
                    assert rec["kind"]=="import_plt" and rec["symbol"] in allowed
                    assert width==4 or not rec["symbol"].startswith("w")
                    if kind>=2 and width==4:assert rec["symbol"]=="wmemset"
            visiting.remove(v);bodies[v]=b
        visit(root,0)
        if kind in (0,1):
            assert bodies[root]["size"]==72 and set(root_edges)=={40,60}
            assert root_edges[40]["target_va"]==SCALAR[width]
            if kind==0:
                assert root_edges[60]["target_va"]==COPY[width] and root in inspection["roots"]
            else:assert "::move(" in native[root_edges[60]["target_va"]]["name"]
        if kind==2:
            targets={r["target_va"] for r in root_edges.values()}
            assert targets=={SCALAR[width],FILL[width]}
        if kind==3:assert all(r["kind"]=="import_plt" for r in root_edges.values())
        out[root]=dict(root=root,kind=kind,width=width,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
    return out

def replay(d,seed):
    root=d["root"];kind=d["kind"];width=d["width"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,1,2,7,5,4,0,9)[mode];size=n*width
    source=BUF+32*width
    dest=BUF+80*width
    if kind==1 and mode>=4:dest=source+{4:width,5:-width,6:0,7:0}[mode]
    if kind>=2:source=0
    value=(0,0xff,0x80,0x12345678,0xffffffff,0x7fffffff,0x01020304,0x87654321)[mode]&((1<<(8*width))-1)
    initial=bytes((seed*19+i*7+i//width*13)&255 for i in range(128*width))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};imports={};trace=[];reads=set();writes=set();synthetic_reads=set();synthetic_writes=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[];resume=[None]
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
    mem(BUF,initial);mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(dest,source,n) if kind<2 else (dest,n,value)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=span(source,size) if kind<2 else set()
    allowed_wr=span(dest,size)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,length,val,_):
        s=span(at,length)
        if STACK<=at and at+length<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,length))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
        else:fail(("unexpected_access",k,at,length))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            t=int(args[1:],0);assert pc==t
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":links.append(bias+prev+4)
        elif op=="ret":assert links and at==links.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,length,_):
        pc=at-bias
        try:
            assert length==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in imports:
                r=imports[pc];sym=r["symbol"];assert not events
                assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]
                a,b,c=(uc.reg_read(regs[i]) for i in range(3))
                assert a==dest and c==(n if sym.startswith("w") else size)
                if kind<2:
                    assert b==source
                    if size:
                        snapshot=bytes(uc.mem_read(b,size))
                        assert snapshot==initial[b-BUF:b-BUF+size]
                        uc.mem_write(a,snapshot);synthetic_reads.update(span(b,size))
                else:
                    b&=(1<<(8*width))-1;assert b==value
                    if size:uc.mem_write(a,value.to_bytes(width,"little")*n)
                synthetic_writes.update(span(a,size))
                events.append(dict(symbol=sym,target=pc,args=[a,b,c],result=a))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],a)
                resume[0]=links.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(2):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,bad
        if resume[0] is None:break
        next_pc=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert reads|synthetic_reads==allowed_rd and writes|synthetic_writes==allowed_wr
    if kind<2:
        assert (root+40 in trace)==(n==1) and (root+60 in trace)==(n!=1)
        if n>1:assert len(events)==1
    final=bytes(u.mem_read(BUF,len(initial)));off=dest-BUF
    assert final[:off]==initial[:off] and final[off+size:]==initial[off+size:]
    result=u.reg_read(regs[0]) if kind==3 else 0
    return dict(va=root,seed=seed,kind=kind,width=width,count=n,value=value,source=source,destination=dest,result=result,initial=initial.hex(),final=final.hex(),reads=sorted(reads),writes=sorted(writes),synthetic_reads=sorted(synthetic_reads),synthetic_writes=sorted(synthetic_writes),slot_reads=sorted(slot_reads),events=events,trace=trace)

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
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain="bounded character buffers, original scalar and wrapper instructions, synthetic libc copy/move/fill; no full string lifetime or ABI")
    (a.out/"string_buffer_adapters_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"string_buffer_adapters_fixtures.txt").open("w") as f:
        for c in cases:print(*(c[k] for k in ("va","seed","kind","width","count","value","source","destination","result","initial","final")),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
