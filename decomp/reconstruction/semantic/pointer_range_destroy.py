#!/usr/bin/env python3
"""Finite contiguous pointer-range destruction. Actual loop, addressof
and allocator traits wrapper execute; typed normal-return element destroy
boundary only. No destruction of payload, free or unwind claimed.
"""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
import frontier185 as frontier
CATALOG=frontier.CATALOG
MAP=0x900100
NEW=0x1300100
BUFFER=0x1500100
CASES=32


SRC=0x1100100
FIRST=OBJ
LAST=OBJ+0x100
ALLOC=OBJ+0x200
GROUPS={
 "92b8f9cb92b72293b10253e826a11206bb2a191b027ebe5254e362a211a57274":(3,16),
 "4f8a039c75389a2cf037eed835130567d4f0dd05a2f8357f4f09bbae4bc69fd7":(3,40),
 "da5f899020aadb7aef0c9e9984e902a8dbe7a153a7f1cbcbe1b1c608f0f60d6f":(3,48),
 "d6ed303f58805eaed200c4f4f3ff3c662a65066a5dc30ff96f5f4d0f08d78f25":(2,8),
 "7c2239c057983d5e9e53f6ee9d39a60cabb68767f881efe0f2ed49847e29e8e8":(2,32),
}
def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    selected={}
    for sha,(count,stride) in GROUPS.items():
        g=groups[sha];assert g["size"]==80 and len(g["members"])==count
        for r in g["members"]:
            v=r["va"];row=current[v];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
            selected[v]=(sha,stride)
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def edges(b):
        v=b["va"];size=b["size"];es={}
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es[off]=rec
        if v in saved:assert es=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es
    out={}
    for root,(sha,stride) in sorted(selected.items()):
        b=exact(root);assert b["size"]==80 and b["name"].startswith("void std::_Destroy<")
        es=edges(b);assert set(es)=={28,40}
        ws=[int(w,16) for w in b["words"]]
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<20I",*ws))==sha
        assert ws[12]==0x91000000+(stride<<10)
        addr=es[28]["target_va"];ab=exact(addr)
        assert current[addr]["semantic_model"]=="NonOwningHelperModel::address_of" and not edges(ab)
        tr=es[40]["target_va"];tb=exact(tr);te=edges(tb)
        assert current[tr]["semantic_model"]=="FramedDelegationModel::defined_plt"
        assert tb["size"]==36 and set(te)=={24} and "__alloc_traits<" in tb["name"] and ">::destroy(" in tb["name"]
        target=te[24]["target_va"];db=exact(target)
        assert db["name"].startswith("ubiservices::ContainerAllocator<") and ">::destroy(" in db["name"]
        assert current[target]["machine_lift"] or current[target]["semantic_model"]
        boundaries={tr+24:dict(kind=4,body=db,binding=te[24],snapshot_size=0)}
        calls={root+o:r["branch_va"] for o,r in es.items()};calls[tr+24]=te[24]["branch_va"]
        bindings={r["branch_va"]:r for r in (*es.values(),te[24])}
        out[root]=dict(root=root,stride=stride,address=addr,traits=tr,boundaries=sorted(boundaries.items()),bodies=[ab,tb,b],bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=[])
    assert len(out)==13
    return out
def replay(d,seed):
    root=d["root"];stride=d["stride"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    n=(0,1,2,3,7,9,16,23)[mode%8];start=BUFFER+0x1000*(mode//8)+stride*(mode%3)
    allocator=OBJ
    regions={allocator:bytes((seed+i*3)&255 for i in range(32)),start:bytes((seed+i*7)&255 for i in range(max(n,1)*stride))}
    final_regions=regions.copy();rd=set();wr=set();checks={};snapshots={};group="pointer-destroy"
    target=d["boundaries"][0][1]["body"]["va"]
    expected=[[4,target,allocator,start+i*stride,0,0] for i in range(n)]
    args=[start,start+n*stride,allocator]
    inputs=[root,seed,stride,start,n,allocator,target];output=[]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None]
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
    boundaries=dict(d["boundaries"]);targets={}
    for site,e in boundaries.items():
        b=e["body"];v=b["va"]
        if v not in targets:body(v,b["words"][:1]);targets[v]=e
    bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"])
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):
        bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        else:fail(("unexpected_access",k,at,size))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and at==returns.pop()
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
            assert pc not in d["excluded_sites"]
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                ev=[k,pc,x,y if k in (2,3,4,5,6) else 0,z if k in (5,6) else 0,plan[5]]
                assert ev==plan
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                if k in (2,3,5):uc.reg_write(regs[0],plan[5])
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=50000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(sorted(reads^rd),sorted(writes^wr))
    assert trace.count(d["address"])==trace.count(d["traits"])==n
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    output.extend([len(events),*[x for e in events for x in e]])
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)


def generate(a):
    current,rank=frontier.load(a.catalog,a.inspection);ds=derive(a.elf.read_bytes(),rank,current)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"pointer_range_destroy_fixtures.txt").open("w") as f:
        f.write("gt403-pointer-range-destroy-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.CATALOG,inspection_artifact=frontier.RANK,models=models,cases=cases,structural_rejections=[],rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"pointer_range_destroy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} cases, {len(rejected)} replay rejects")
    assert len(models)==13 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
