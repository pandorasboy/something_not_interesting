#!/usr/bin/env python3
"""ProfileId iterator-to-String storage orchestration, not ID conversion.
Exact original allocation wrapper and element loop. Allocation and each
typed String construction are explicit synthetic successful boundaries."""
import argparse,csv,json,pathlib,struct
from vector_byte_fill import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    INSPECTION_SHA,INVENTORY_SHA,SUMMARY_SHA,OBJ,BUF,STACK,SP,STOP,MASK)

RANGE=0x16305b4
LOOP=0x165b244
ALLOC=0x15c0014
CONSTRUCT=0x16784b4
ROOTS={RANGE:0,LOOP:1}
SOURCE=0x900100
DEAD={132:"__cxa_end_catch",140:"_Unwind_Resume",144:"__cxa_begin_catch",160:"_ZSt8_Destroy",164:"__cxa_rethrow"}
GRAPH={RANGE:{36:0x165b208,52:ALLOC,108:0x155d56c,128:LOOP},
       LOOP:{44:0x15b50f4,56:0x153ddb8,72:CONSTRUCT,80:0x153dd78,104:0x153dd34}}

def derive(data,inspection,native):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in inspection["bodies"]};out={}
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=native[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    assert native[ALLOC]["semantic_model"]=="AllocationGrowthFamiliesModel::VectorAllocate"
    assert native[CONSTRUCT]["semantic_model"]=="OrderedDelegationModel::calls_2"
    assert native[0x153dd78]["semantic_model"]=="PointerIteratorModel::advance (stride=16)"
    assert native[0x155d56c]["semantic_model"]=="NonOwningHelperModel::allocator_reference"
    def edge(v,off,w):
        t=v+off+4*lift.sign_value(w&0x3ffffff,26)
        rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
        assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
        assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
        if v in saved:
            e,=[e for e in saved[v]["edges"] if e["offset"]==off];assert e["binding"]==rec
        return rec
    # Inspect the exact, already-modeled typed construction adapter and
    # its two concrete callees. No conversion/constructor body is executed
    # or credited here; fixture snapshots are supplied independently.
    cb=exact(CONSTRUCT);dependency=[]
    assert "construct<ubiservices::ProfileId>" in cb["name"] and "ContainerAllocator<ubiservices::String>" in cb["name"]
    for i,word in enumerate(cb["words"]):
        w=int(word,16);off=4*i
        assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
        if w&0x7c000000!=0x14000000:continue
        t=CONSTRUCT+off+4*lift.sign_value(w&0x3ffffff,26)
        if CONSTRUCT<=t<CONSTRUCT+cb["size"]:continue
        rec=edge(CONSTRUCT,off,w);dependency.append(dict(offset=off,binding=rec,body=exact(rec["target_va"])))
    assert len(dependency)==2
    for root,kind in ROOTS.items():
        row=native[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        assert root in saved
        bodies={};bindings={};calls={};excluded=[];visiting=set();boundaries={}
        def visit(v,depth):
            assert depth<=10 and v not in visiting
            if v in bodies:return
            assert len(bodies)<64
            b=exact(v);assert any(a.startswith(("_ZSt","_ZNSt","_ZN9__gnu_cxx","_ZNK9__gnu_cxx")) for a in b["aliases"]),b["name"]
            visiting.add(v);dead=DEAD if v==LOOP else {};seen={};live={}
            for i,word in enumerate(b["words"]):
                w=int(word,16);off=i*4;pc=v+off
                assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
                if w&0x7c000000!=0x14000000:continue
                t=pc+4*lift.sign_value(w&0x3ffffff,26)
                if v<=t<v+b["size"]:continue
                rec=edge(v,off,w);target=rec["target_va"]
                if off in dead:
                    assert rec["symbol"].startswith(dead[off]);seen[off]=dead[off]
                    excluded.append(dict(owner=v,offset=off,binding=rec));continue
                live[off]=target;calls[pc]=t;bindings[t]=rec
                if target in (ALLOC,CONSTRUCT):
                    assert (v,off)==((RANGE,52) if target==ALLOC else (LOOP,72))
                    boundaries[target]=dict(binding=rec,owner=v,offset=off,body=exact(target))
                else:visit(target,depth+1)
            assert seen==dead
            if v in GRAPH:assert live==GRAPH[v] and b["size"]==(156 if v==RANGE else 180)
            visiting.remove(v);bodies[v]=b
        visit(root,0)
        out[root]=dict(root=root,kind=kind,bodies=list(bodies.values()),bindings=list(bindings.values()),
                       calls=sorted(calls.items()),excluded=excluded,boundaries=list(boundaries.values()),
                       construct_dependency_evidence=dependency)
    return out

def replay(d,seed):
    root=d["root"];kind=d["kind"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,0,1,2,3,4,7,5)[mode]
    src=SOURCE+16*(1+mode%2)
    dest=BUF+16+8*(seed&1) if n or (kind==1 and mode==1) else 0
    obj=bytes((seed*19+i*7)&255 for i in range(48))
    source=bytes((seed*29+i*13)&255 for i in range(160))
    payload=bytes((seed*13+i*11)&255 for i in range(96))
    # Explicit synthetic constructor outcomes, not a purported conversion
    # algorithm or an inference about actual identifier contents.
    outcomes=bytes((seed*31+i*23+77)&255 for i in range(8*n))
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();synthetic=set();slot_reads=set();stack_writes=set();events=[];links=[STOP];last=[None];bad=[];resume=[None]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&4096*-1,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for i in dis.disasm(raw,v):
            assert i.address not in code
            code[i.address]=(i.mnemonic,i.op_str);owners[i.address]=v
    for b in d["bodies"]:body(b["va"],b["words"])
    boundaries={b["body"]["va"]:b for b in d["boundaries"]}
    for v,b in boundaries.items():body(v,b["body"]["words"][:1])
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for p,b in ((OBJ,obj),(SOURCE,source),(BUF,payload)):mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(OBJ,src,src+16*n,0) if kind==0 else (src,src+16*n,dest,OBJ)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    allowed_rd=span(OBJ,8) if kind==0 else set()
    allowed_wr=span(OBJ,24) if kind==0 else set()
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    expected=[]
    if kind==0:expected.append((ALLOC,[OBJ,n],dest))
    for i in range(n):expected.append((CONSTRUCT,[OBJ,dest+8*i,src+16*i],0))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            if k!=UC_MEM_WRITE and not s<=writes:fail(("uninitialized_receiver_read",at,size))
            (writes if k==UC_MEM_WRITE else reads).update(s)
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
            assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            if pc in boundaries:
                v,ea,er=expected[len(events)];assert v==pc
                b=boundaries[pc];r=b["binding"]
                assert trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==links[-1]==bias+b["owner"]+b["offset"]+4
                assert [uc.reg_read(regs[i]) for i in range(len(ea))]==ea
                if pc==CONSTRUCT:
                    idx=len(events)-(kind==0)
                    assert 0<=idx<n and bytes(uc.mem_read(ea[2],16))==source[ea[2]-SOURCE:ea[2]-SOURCE+16]
                    uc.mem_write(ea[1],outcomes[8*idx:8*idx+8]);synthetic.update(span(ea[1],8))
                events.append(dict(target=pc,args=ea,result=er))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                if pc==ALLOC:uc.reg_write(regs[0],er)
                resume[0]=links.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,bad
        if resume[0] is None:break
        next_pc=resume[0]
    assert len(events)==len(expected) and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not links
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert reads==allowed_rd and writes==allowed_wr and synthetic==span(dest,n*8)
    assert bytes(u.mem_read(SOURCE,len(source)))==source
    final_obj=bytes(u.mem_read(OBJ,len(obj)));final_payload=bytes(u.mem_read(BUF,len(payload)))
    assert final_obj[24:]==obj[24:]
    off=dest-BUF if n else 0
    assert final_payload[:off]==payload[:off] and final_payload[off+n*8:]==payload[off+n*8:]
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in ((OBJ,obj),(SOURCE,source),(BUF,payload)))
    result=u.reg_read(regs[0]) if kind else 0
    return dict(va=root,seed=seed,kind=kind,count=n,source_address=src,destination=dest,result=result,
                initial_object=obj.hex(),source=source.hex(),initial_payload=payload.hex(),outcomes=outcomes.hex() or "-",
                final_object=final_obj.hex(),final_payload=final_payload.hex(),
                reads=sorted(reads),writes=sorted(writes),synthetic_writes=sorted(synthetic),
                slot_reads=sorted(slot_reads),events=events,trace=trace)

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
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16679685859,inspection_artifact=16674759104,models=list(models.values()),cases=cases,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"profile_string_range_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    with (a.out/"profile_string_range_fixtures.txt").open("w") as f:
        for c in cases:print(*(c[k] for k in ("va","seed","kind","count","source_address","destination","result","initial_object","source","initial_payload","outcomes","final_object","final_payload")),file=f)
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
