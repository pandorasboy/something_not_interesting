#!/usr/bin/env python3
"""Vector single/range erase over initialized contiguous snapshots. Exact
iterator helpers, copy forwarding and assignment loop, erase-at-end and
destroy traversal execute. Typed synthetic element assignment and destruction
only; no actual nontrivial payload lifetime, exception or allocator semantics.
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
 "0f058d411e0be1da67b6353fffd9b90cf930f61fc2ac6316152c5d2ae84ab6bb":(11,56,False,184),
 "b06757560e03050c70e08b11954fa00c2a2adea4cc50e4826c04ad8fb2750a61":(3,64,False,176),
 "002aa421c9ea63db14d6c7e879e3d63f6fbeeefed23a4c5696a0351933dd8641":(3,48,False,184),
 "13c8cd00c9ace09ef03f305f718672454326aad864cf830d262e58c34158bab3":(5,8,True,168),
 "73c0ff81f539f26f535ab18bafcd9e23c312a42effc38f6639da568c19bb8824":(5,56,True,168),
 "60a04cfe6ee260b18f9ce69c1e115a06ef2effb852e27ff7006907fa6b242524":(3,64,True,168),
 "2e1e76d2e85fd5709a399ef73f3ef2925cbc7c3a8b628f6020e41bc0d36ec31f":(2,16,True,168),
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
    for sha,(count,stride,single,size) in GROUPS.items():
        g=groups[sha];assert g["size"]==size and len(g["members"])==count
        for r in g["members"]:
            v=r["va"];row=current[v];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
            selected[v]=(sha,stride,single,size)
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
    out={};excluded=[]
    def modeled(v,model=None):
        row=current[v];assert row["defined_symbol"]=="1" and (row["machine_lift"] or row["semantic_model"])
        if model is not None:assert row["semantic_model"]==model or row["machine_lift"]==model
    for root,(sha,stride,single,size) in sorted(selected.items()):
        try:
            b=exact(root);assert b["size"]==size and b["name"].startswith("std::vector<") and "::_M_erase(" in b["name"]
            es=edges(b);assert set(es)==({28,40,56,80,92,108,148} if single else {32,52,68,88,104,112,124,140,size-20})
            ws=[int(w,16) for w in b["words"]]
            for o in es:ws[o//4]&=0xfc000000
            assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
            copy=es[108 if single else 104]["target_va"];modeled(copy,"OrderedDelegationModel::calls_3")
            cb=exact(copy);ce=edges(cb);assert cb["size"]==76 and set(ce)=={28,40,56} and ce[28]==ce[40]
            assert " std::copy<" in cb["name"]
            cv=ce[56]["target_va"];modeled(cv,"IteratorCopyBulkModel::Copy")
            if single:
                assert ws[30]==0xd1000001+(stride<<10)
                tr=es[148]["target_va"];erase=0;destroy_loop=0
            else:
                erase=es[size-20]["target_va"];modeled(erase,"VectorRangeEraseModel::EraseAtEnd")
                eb=exact(erase);ee=edges(eb);assert eb["size"]==88 and set(ee)=={24,44,60}
                modeled(ee[24]["target_va"],f"VectorSpanModel::size (stride={stride})")
                modeled(ee[44]["target_va"],"NonOwningHelperModel::allocator_reference")
                destroy_loop=ee[60]["target_va"];modeled(destroy_loop,"VectorElementDestructionFamiliesModel::DestroyRange")
                lb=exact(destroy_loop);le=edges(lb);assert lb["size"]==80 and set(le)=={28,40}
                assert int(lb["words"][12],16)==0x91000000+(stride<<10)
                tr=le[40]["target_va"]
            tb=exact(tr);te=edges(tb);modeled(tr,"FramedDelegationModel::defined_plt")
            assert tb["size"]==36 and set(te)=={24} and "__alloc_traits<" in tb["name"] and ">::destroy(" in tb["name"]
            dt=te[24]["target_va"];db=exact(dt);modeled(dt)
            assert db["name"].startswith("ubiservices::ContainerAllocator<") and ">::destroy(" in db["name"]
            element=db["name"].split("ContainerAllocator<",1)[1].split(">::destroy(",1)[0].replace(" ","")
            assert b["name"].split("std::vector<",1)[1].replace(" ","").startswith(element+",")
            boundaries={tr+24:dict(kind=4,body=db,binding=te[24],snapshot_size=0)}
            bodies={};bindings={};calls={};visiting=set();copy_loops=set()
            def visit(v,depth,inside_copy=False):
                assert depth<=12 and v not in visiting
                if v in bodies:return
                if v!=root:modeled(v)
                bb=exact(v);visiting.add(v)
                family=current[v]["semantic_model"]=="CopyLoopFamiliesModel::AssignmentLoopBoundary"
                loop=family and "::__copy_m<" in bb["name"]
                if family:
                    assert inside_copy
                    if loop:
                        assert "std::__copy_move<false, false," in bb["name"]
                        copy_loops.add(v)
                    else:
                        assert "std::__copy_move_a<false," in bb["name"] and len(edges(bb))==1
                for off,rec in edges(bb).items():
                    t=rec["target_va"];site=v+off;stub=rec["branch_va"]
                    calls[site]=stub;bindings[stub]=rec
                    if site in boundaries:assert boundaries[site]["body"]["va"]==t
                    elif loop:
                        ab=exact(t);modeled(t)
                        assert ab["name"].replace(" ","").startswith(element+"::operator=(")
                        boundaries[site]=dict(kind=2,body=ab,binding=rec,snapshot_size=stride)
                    else:visit(t,depth+1,inside_copy or t==copy)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert set(boundaries)<=set(calls) and len(boundaries)==2 and len(copy_loops)==1 and copy in bodies and tr in bodies
            out[root]=dict(root=root,stride=stride,single=single,copy=copy,copy_loop=next(iter(copy_loops)),traits=tr,erase=erase,destroy_loop=destroy_loop,boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=[])
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==32
    return out,excluded
def replay(d,seed):
    root=d["root"];stride=d["stride"];single=d["single"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    cap=(1,2,4,5,8,8,9,10)[mode%8]
    used=(1,1,3,5,6,8,8,9)[mode%8] if single else (0,1,3,5,6,8,8,9)[mode%8]
    if single:
        first=(0,0,1,0,5,3,7,2)[mode%8];last=first+1
        if mode>=8:first=used-1-first;last=first+1
    else:
        first,last=((0,0),(0,1),(1,1),(1,3),(3,6),(0,8),(2,5),(9,9))[mode%8]
        if mode>=8:first,last=used-last,used-first
    assert 0<=first<=last<=used<=cap and (not single or last==first+1)
    start=BUFFER+0x1000*(mode//8);p=start+first*stride;q=start+last*stride;end=start+used*stride;newend=end-(last-first)*stride
    obj=struct.pack("<4Q",start,end,start+cap*stride,0x123456789abcdef0+seed)
    want=bytearray(obj)
    payload=bytes((seed*19+i*7+i//stride*13)&255 for i in range(cap*stride));after=bytearray(payload)
    rd=span(OBJ+8,8) if single else span(OBJ,16) if first!=last else set()
    wr=span(OBJ+8,8) if first!=last else set()
    if first!=last:want[8:16]=newend.to_bytes(8,"little")
    targets={e["kind"]:e["body"]["va"] for _,e in d["boundaries"]};expected=[]
    if first!=last:
        for i in range(used-last):
            x=p+i*stride;y=q+i*stride;expected.append([2,targets[2],x,y,0,x])
            after[x-start:x-start+stride]=after[y-start:y-start+stride]
        expected.extend([4,targets[4],OBJ,i,0,0] for i in range(newend,end,stride))
    regions={OBJ:obj,start:payload};final_regions={OBJ:bytes(want),start:bytes(after)}
    args=[OBJ,p] if single else [OBJ,p,q]
    inputs=[root,seed,int(single),stride,start,cap,used,first,last,targets[2],targets[4],*obj,*payload]
    output=[p,*want,*after]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last_pc=[None];bad=[];resume=[None]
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
            if last_pc[0] is not None:transition(last_pc[0],pc,at)
            if at==STOP:u.emu_stop();return
            assert pc not in d["excluded_sites"]
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                ev=[k,pc,x,y,0,x if k==2 else 0]
                assert ev==plan
                if k==2:
                    assert start<=x<x+stride<=y<y+stride<=end and x%stride==y%stride
                    uc.mem_write(x,bytes(uc.mem_read(y,stride)))
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                if k==2:uc.reg_write(regs[0],x)
                resume[0]=returns.pop();last_pc[0]=None;uc.emu_stop();return
            trace.append(pc);last_pc[0]=pc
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
    assert trace.count(d["copy"])==int(first!=last and last<used) and trace.count(d["copy_loop"])==int(first!=last and last<used)
    assert trace.count(d["traits"])==last-first and u.reg_read(regs[0])==p
    if not single:assert trace.count(d["erase"])==int(first!=last) and trace.count(d["destroy_loop"])==int(first!=last)
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    output.extend([len(events),*[x for e in events for x in e]])
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)


def generate(a):
    current,rank=frontier.load(a.catalog,a.inspection);ds,excluded=derive(a.elf.read_bytes(),rank,current)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"vector_erase_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-vector-erase-frontier-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.CATALOG,inspection_artifact=frontier.RANK,models=models,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"vector_erase_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} cases, {len(rejected)} replay rejects")
    assert models and len(models)+len(excluded)==32 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
