#!/usr/bin/env python3
"""Original deque copy and copy_backward block traversal and mutable adapters.
Exact iterator conversion, difference, advance/subtract, contiguous pointer
copy loops and typed synthetic element assignment. Initialized permuted
noncontiguous blocks, direction-valid overlapping and disjoint ranges.
No actual element lifetime, allocator, network or exception semantics."""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)

from frontier185c import load,eligible,DELTA
GROUP="90d247c1514492bc3ddf1c0a0c6220c55b4f84e1a9049a4f3ab8b4ffa68e6b4c"
STRIDES={0x16109d0:16,0x1610adc:16,0x1658644:48,0x167e0a0:48,0x160655c:40,0x167e350:40,0x1644440:40,0x167e5c4:40,0x1648aac:48,0x1682b4c:48,0x16595a8:104,0x16870f8:104,0x165e438:48,0x16873f0:48}
CASES=32
ITERS=0x1100100
OUT=ITERS+96
MAPS=(0x1200100,0x1300100)
BASE=0x1400100
BLOCKS=7
def element(n):
    s=n.split("std::_Deque_iterator<",1)[1];depth=0
    for i,c in enumerate(s):
        if c=="<":depth+=1
        elif c==">":depth-=1
        elif c=="," and depth==0:return s[:i].replace(" ","")
    raise AssertionError(n)
def derive(data,rank,current,prior,lane):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    group,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert group["size"]==156 and group["count"]==14
    pairs={}
    for r in group["members"]:
        assert eligible(current,prior,r["va"])
        child=r["edges"][-1]["binding"]["target_va"];assert child in STRIDES and eligible(current,prior,child)
        pairs[r["va"]]=child
    assert set(pairs.values())==set(STRIDES)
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
    def modeled(v):
        assert current[v]["defined_symbol"]=="1" and (current[v]["machine_lift"] or current[v]["semantic_model"]),("unmodeled dependency",hex(v),current[v]["name"])
    for adapter,child in sorted(pairs.items()):
        backward=" std::copy_backward<" in current[adapter]["name"]
        if backward!=(lane=="backward"):continue
        stride=STRIDES[child];count=512//stride
        # Both adapter and block loop are independently entered/tested.
        for root in (adapter,child):
            try:
                ab=exact(adapter);ae=edges(ab);cb=exact(child);ce=edges(cb)
                assert ab["size"]==156 and set(ae)=={36,48,60,128} and ae[36]==ae[48] and ae[128]["target_va"]==child
                ws=[int(w,16) for w in ab["words"]]
                for o in ae:ws[o//4]&=0xfc000000
                assert digest(struct.pack("<39I",*ws))==GROUP
                assert element(ab["name"])==element(cb["name"])
                assert (" std::copy_backward<" if backward else " std::copy<") in cb["name"]
                assert cb["size"] in ((384,432,504) if backward else (268,300,332))
                off=cb["size"]-96 if backward else cb["size"]-96
                # 384->288,432->336,504->408; 268->172,300->204,332->236.
                copy=ce[off]["target_va"];modeled(copy)
                assert current[copy]["semantic_model"]=="OrderedDelegationModel::calls_3"
                assert (" std::copy_backward<" if backward else " std::copy<") in current[copy]["name"]
                bodies={};bindings={};calls={};boundaries={};visiting=set();copy_loops=set();bufsizes=set()
                el=element(ab["name"])
                def visit(v,depth,inside_copy=False):
                    assert depth<=16 and v not in visiting
                    if v in bodies:return
                    if v not in (root,child):modeled(v)
                    bb=exact(v);visiting.add(v)
                    loop=("::__copy_move_b<" if backward else "::__copy_m<") in bb["name"] and ("std::__copy_move_backward<false, false," if backward else "std::__copy_move<false, false,") in bb["name"]
                    if loop:
                        assert inside_copy and current[v]["semantic_model"]=="CopyLoopFamiliesModel::AssignmentLoopBoundary"
                        copy_loops.add(v)
                        asm=list(dis.disasm(bytes.fromhex("".join(int(w,16).to_bytes(4,"little").hex() for w in bb["words"])),v))
                        assert any(ins.mnemonic in ("add","sub") and ins.op_str.endswith("#"+hex(stride)) for ins in asm) or stride==16
                    for offset,rec in edges(bb).items():
                        t=rec["target_va"];site=v+offset;stub=rec["branch_va"]
                        calls[site]=stub;bindings[stub]=rec
                        if rec["symbol"]=="_ZSt16__deque_buf_sizem":
                            inst=list(dis.disasm(bytes.fromhex("".join(int(w,16).to_bytes(4,"little").hex() for w in bb["words"])),v))
                            assert offset>=4 and inst[offset//4-1].mnemonic=="mov" and inst[offset//4-1].op_str in (f"w0, #{hex(stride)}",f"x0, #{hex(stride)}")
                            bufsizes.add(v)
                        if loop:
                            target=exact(t);modeled(t)
                            assert (el+"::operator=(") in target["name"].replace(" ",""),target["name"]
                            boundaries[site]=dict(kind=2,body=target,binding=rec,snapshot_size=stride)
                        else:visit(t,depth+1,inside_copy or t==copy)
                    visiting.remove(v);bodies[v]=bb
                visit(root,0)
                assert child in bodies and copy in bodies and len(boundaries)==1 and len(copy_loops)==1 and bufsizes
                out[root]=dict(root=root,adapter=adapter,child=child,direct=root==child,backward=backward,stride=stride,count=count,copy=copy,copy_loop=next(iter(copy_loops)),boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=[],buffer_size_helpers=sorted(bufsizes))
            except (AssertionError,KeyError,ValueError,TypeError):
                excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==14
    return out,excluded
def replay(d,seed):
    root=d["root"];stride=d["stride"];count=d["count"];back=d["backward"];direct=d["direct"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    block_bytes=count*stride
    perm=(4,1,6,0,3,5,2) if seed&1 else (3,6,1,5,0,2,4)
    blocks=[[BASE+0x2000*(j*BLOCKS+i) for i in perm] for j in range(2)]
    block_addrs=[p for arr in blocks for p in arr]
    def fields(j,k):
        node,index=divmod(k,count);assert 0<=node<BLOCKS
        p=blocks[j][node]
        return (p+index*stride,p,p+block_bytes,MAPS[j]+8*node)
    def ptr(j,k):return fields(j,k)[0]
    n=(0,1,2,count-1,count,count+1,2*count+1,count+2)[mode%8]
    s=count+(0,1,count-1,count//2,0,count-1,1,count//2)[mode%8]
    dm=0 if mode>=8 else 1
    dest=s+((1 if back else -1)*(1+mode%3)) if dm==0 else count+(count-1,0,1,count//2,0,1,count-1,0)[mode%8]
    assert 0<=s<=s+n<BLOCKS*count and 0<=dest<=dest+n<BLOCKS*count
    f,l,t=fields(0,s),fields(0,s+n),fields(dm,dest+n if back else dest)
    old=struct.pack("<16Q",*f,*l,*t,*([0xa9a9a9a9a9a9a9a9]*4))
    end=fields(dm,dest if back else dest+n)
    final=struct.pack("<16Q",*(f if not direct or back else l),*(l if not direct or not back else f),*(end if direct else t),*end)
    payload={p:bytes((seed*19+j*31+i*7+i//stride*13)&255 for i in range(block_bytes)) for j,p in enumerate(block_addrs)}
    after={p:bytearray(b) for p,b in payload.items()}
    payload_starts={p+i*stride for p in block_addrs for i in range(count)}
    def location(j,k):
        node,index=divmod(k,count);return blocks[j][node],index*stride
    target=d["boundaries"][0][1]["body"]["va"];expected=[]
    for i in (range(n-1,-1,-1) if back else range(n)):
        p,o=location(dm,dest+i);q,z=location(0,s+i);x=p+o;y=q+z
        assert x!=y
        expected.append([2,target,x,y,0,x]);after[p][o:o+stride]=after[q][z:z+stride]
    chunks=0;remaining=n;si=s+n if back else s;di=dest+n if back else dest
    while remaining:
        a=(si%count or count) if back else count-si%count
        b=(di%count or count) if back else count-di%count
        step=min(remaining,a,b);assert step>0;remaining-=step;chunks+=1
        si+=-step if back else step;di+=-step if back else step
    regions={ITERS:old,**{p:struct.pack("<"+"Q"*BLOCKS,*blocks[i]) for i,p in enumerate(MAPS)},**payload}
    final_regions={**regions,ITERS:final,**{p:bytes(b) for p,b in after.items()}}
    rd=span(ITERS,96)|span(MAPS[0],8*BLOCKS)|span(MAPS[1],8*BLOCKS)
    wr=span(OUT,32)|(span(ITERS+(32 if back else 0),32)|span(ITERS+64,32) if direct else set())
    args=[ITERS,ITERS+32,ITERS+64]
    inputs=[root,seed,int(back),int(direct),stride,count,dm,s,n,dest,target,*MAPS,*block_addrs,*struct.unpack("<16Q",old),*[v for p in block_addrs for v in payload[p]]]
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
    u.reg_write(regs[8],OUT);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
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
                assert k==2 and x in payload_starts and y in payload_starts and x!=y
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
    assert reads<=rd and writes<=wr and span(OUT,32)<=writes
    assert trace.count(d["child"])==1 and trace.count(d["copy"])==chunks and trace.count(d["copy_loop"])==chunks
    assert u.reg_read(regs[0])==OUT
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    output=[*struct.unpack('<16Q',bytes(u.mem_read(ITERS,128))),*[v for p in block_addrs for v in bytes(u.mem_read(p,block_bytes))],len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace,chunks=chunks)

def generate(a):
    current,rank,prior,_=load(a);ds,excluded=derive(a.elf.read_bytes(),rank,current,prior,a.lane)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"deque_block_copy_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-deque-block-copy-frontier-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,lane=a.lane,models=models,cases=cases,rejected=rejected,structural_rejections=excluded,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_block_copy_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert models and len(models)+len(excluded)==14 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--lane",choices=("forward","backward"),required=True);generate(p.parse_args())
