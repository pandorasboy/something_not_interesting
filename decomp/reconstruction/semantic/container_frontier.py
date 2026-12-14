#!/usr/bin/env python3
"""Four normal-return families: direct deleteObject, cache assignment,
deque iterator destroy traversal, and capacity-fit push-back auxiliary.
Original root and typed local helper closures execute; explicit synthetic
destruction, allocation and nontrivial value snapshots, not lifetime semantics.
"""
import argparse,csv,json,pathlib,struct,traceback
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,
    UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,pinned,span,put,
    OBJ,STACK,SP,STOP,MASK,RANK_SHA)
import frontier184b as frontier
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
 "delete":("016ae72fd9a3aa09a3e19df914d222fee1576df1226b8e19fd77ce1b4b10fb08",19,88,{56,76}),
 "cache":("4d1c0be546cd726fe2931faa2317d7a9106e50f0690534784b54563bd3ea77a2",11,88,{24,48}),
 "destroy":("81eb404908b3d2b171f05d80d79136ffa3a7b3b8f6f957863ae25a509422a41e",9,88,{28,32,44,52,64}),
 "push":("a83f9340523582a8969a1a31de6df2daea6fcd79f38c25b9c55d86cca45c80d5",16,192,{28,48,76,104,132,140,144,172,176}),
}
def derive(data,rank,current,group):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    sha,count,size,offsets=GROUPS[group]
    selected={r["va"] for r in groups[sha]["members"] if current[r["va"]]["defined_symbol"]=="1" and not current[r["va"]]["machine_lift"] and not current[r["va"]]["semantic_model"]}
    assert len(selected)==count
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
    def stride_of(b):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in b["words"])
        ins=list(dis.disasm(raw,b["va"]));assert ins[14].mnemonic=="bl"
        r={"x0":1}
        for i in ins[15:]:
            p=i.op_str.split(", ")
            if i.mnemonic=="add" and p==["x1","x19","x0"]:return r["x0"]
            assert p[0] in ("x0","x1","x2")
            if i.mnemonic=="mov":r[p[0]]=r[p[1]]
            elif i.mnemonic=="lsl":r[p[0]]=r[p[1]]<<int(p[2][1:],0)
            elif i.mnemonic=="add":r[p[0]]=r[p[1]]+r[p[2]]
            elif i.mnemonic=="sub":r[p[0]]=r[p[1]]-r[p[2]]
            else:raise ValueError("unproven stride arithmetic")
        raise ValueError("missing block end")
    out={};excluded=[]
    def modeled(v,model=None):
        row=current[v]
        assert row["machine_lift"] or row["semantic_model"],(hex(v),row["name"])
        if model is not None:assert row["semantic_model"]==model or row["machine_lift"]==model
    def shape(b,es,h):
        ws=[int(w,16) for w in b["words"]]
        for o in es:ws[o//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==h
    def bind(boundaries,owner,off,rec,kind,sz=0):
        target=rec["target_va"];b=exact(target)
        boundaries[owner+off]=dict(kind=kind,body=b,binding=rec,snapshot_size=sz)
        return target
    for root in sorted(selected):
        try:
            b=exact(root);assert b["size"]==size
            es=edges(b);assert set(es)==offsets
            shape(b,es,sha)
            boundaries={};dead=set();extra={};stride=0
            if group=="delete":
                assert b["name"].startswith("void ubiservices::deleteObject<")
                dtype=b["name"].split("deleteObject<",1)[1].rsplit(">(",1)[0].replace(" ","")
                target=bind(boundaries,root,56,es[56],0)
                db=exact(target)
                assert es[56]["symbol"].endswith("D1Ev") and db["name"].split("::~",1)[0].replace(" ","")==dtype
                f=es[76]["target_va"];fb=exact(f);fe=edges(fb)
                assert fb["size"]==52 and set(fe)=={32} and fb["name"].startswith("void ubiservices::freeMemory<")
                assert fb["name"].split("freeMemory<",1)[1].rsplit(">(",1)[0].replace(" ","")==dtype
                modeled(f,"AllocatorFamiliesModel::FreeReference")
                assert fe[32]["symbol"]=="_Z10EalMemFreePv" and fe[32]["target_va"]==0x1401c80
                bind(boundaries,f,32,fe[32],1);modeled(0x1401c80,"AllocatorFamiliesModel::Free")
                extra=dict(free_ref=f)
            elif group=="cache":
                assert b["name"].startswith("ubiservices::CacheBase<ubiservices::SpaceId,") and "::CacheEntry::operator=(" in b["name"]
                a=es[24]["target_va"];c=es[48]["target_va"]
                for v,off,kind,prefix,child,sz in ((a,24,2,"ubiservices::SpaceId::operator=","ubiservices::Guid::operator=",16),(c,48,3,"ubiservices::AsyncResultInternal<","ubiservices::AsyncResult<",24)):
                    bb=exact(v);ee=edges(bb);modeled(v,"FramedDelegationModel::defined_plt")
                    assert bb["size"]==40 and bb["name"].startswith(prefix) and "operator=(" in bb["name"] and set(ee)=={24}
                    t=bind(boundaries,v,24,ee[24],kind,sz);modeled(t)
                    assert exact(t)["name"].startswith(child) and "::operator=(" in exact(t)["name"]
                extra=dict(space=a,async_result=c)
            elif group=="destroy":
                assert b["name"].startswith("void std::_Destroy<std::_Deque_iterator<")
                for off,model in ((28,"NonOwningHelperModel::iterator_dereference_address"),(32,"NonOwningHelperModel::address_of"),(44,"FramedDelegationModel::defined_plt"),(52,"closed_call_local_binding"),(64,"closed_call_local_binding")):modeled(es[off]["target_va"],model)
                it=es[52]["target_va"];ib=exact(it);ie=edges(ib)
                assert ib["size"]==104 and ib["name"].endswith("::operator++()") and set(ie)=={72}
                sn=ie[72]["target_va"];sb=exact(sn);modeled(sn,"closed_call_local_binding")
                assert "::_M_set_node(" in sb["name"]
                stride=stride_of(sb)
                w=int(ib["words"][5],16);assert w&0xffc003ff==0x91000001 and ((w>>10)&0xfff)==stride and 1<=stride<=512
                tr=es[44]["target_va"];tb=exact(tr);te=edges(tb)
                assert tb["size"]==36 and set(te)=={24} and "__alloc_traits<" in tb["name"] and ">::destroy(" in tb["name"]
                t=bind(boundaries,tr,24,te[24],4)
                assert exact(t)["name"].startswith("ubiservices::ContainerAllocator<") and ">::destroy(" in exact(t)["name"]
                modeled(t)
                extra=dict(increment=it,setnode=sn)
            else:
                assert b["name"].startswith("std::deque<") and "::_M_push_back_aux(" in b["name"]
                reserve=es[28]["target_va"];rb=exact(reserve);re=edges(rb)
                assert rb["size"]==96 and "::_M_reserve_map_at_back(" in rb["name"] and set(re)=={84}
                modeled(reserve,"DequeMapCapacity::Recenter");modeled(re[84]["target_va"],"DequeMapCapacity::Recenter")
                dead.add(reserve+84)
                node=es[48]["target_va"];nb=exact(node);ne=edges(nb)
                assert nb["size"]==60 and nb["name"].endswith("::_M_allocate_node()") and set(ne)=={24,40}
                modeled(node,"OrderedDelegationModel::calls_2")
                w=int(nb["words"][5],16);assert w&0xffe0001f==0xd2800000;stride=(w>>5)&0xffff
                assert ne[24]["symbol"]=="_ZSt16__deque_buf_sizem" and 1<=stride<=512
                alloc=bind(boundaries,node,40,ne[40],5)
                ab=exact(alloc);modeled(alloc)
                assert ab["name"].startswith("ubiservices::ContainerAllocator<") and ab["name"].endswith("::allocate(unsigned long, void const*)")
                assert current[alloc]["semantic_model"].endswith("::ContainerAllocate")
                t=bind(boundaries,root,76,es[76],6,stride)
                assert exact(t)["name"].startswith(ab["name"].split("::allocate(")[0]+"::construct(")
                sn=es[104]["target_va"];sb=exact(sn);modeled(sn,"closed_call_local_binding")
                assert "::_M_set_node(" in sb["name"] and stride_of(sb)==stride
                assert [es[o]["symbol"] for o in (132,140,144,176)]==["__cxa_end_catch","_Unwind_Resume","__cxa_begin_catch","__cxa_rethrow"]
                assert "::_M_deallocate_node(" in exact(es[172]["target_va"])["name"]
                dead|={root+o for o in (132,140,144,172,176)}
                extra=dict(reserve=reserve,node=node,setnode=sn)
            bodies={};bindings={};calls={};visiting=set()
            def visit(v,depth):
                assert depth<=10 and v not in visiting
                if v in bodies:return
                if v!=root:modeled(v)
                bb=exact(v);visiting.add(v)
                for off,rec in edges(bb).items():
                    t=rec["target_va"];site=v+off;stub=rec["branch_va"]
                    if site in dead:continue
                    calls[site]=stub;bindings[stub]=rec
                    if site in boundaries:assert boundaries[site]["body"]["va"]==t
                    else:visit(t,depth+1)
                visiting.remove(v);bodies[v]=bb
            visit(root,0)
            assert set(boundaries)<=set(calls)
            out[root]=dict(root=root,group=group,stride=stride,boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=sorted(dead),**extra)
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded
def replay(d,seed):
    root=d["root"];group=d["group"];stride=d["stride"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    def pattern(n,k):return bytes((i*19+seed*11+k*37)&255 for i in range(n))
    def pack(a):return struct.pack("<"+"Q"*len(a),*a)
    def unpack(b):return list(struct.unpack("<"+"Q"*(len(b)//8),b))
    boundaries=dict(d["boundaries"])
    events=[];rd=set();wr=set();regions={};final_regions={};snapshots={};checks={}
    def region(p,b,want=None):regions[p]=bytes(b);final_regions[p]=bytes(b if want is None else want)
    # Event format: kind, exact target VA, x0, x1, x2, return (or zero).
    def event(k,x,y=0,z=0,ret=0):
        t={e["body"]["va"] for e in boundaries.values() if e["kind"]==k};assert len(t)==1
        events.append([k,next(iter(t)),x,y,z,ret])
    if group=="delete":
        pointee=0 if mode%4==0 else BUFFER+0x1000*mode
        filename=SRC;line=[0,1,0x7fffffff,0xffffffff][mode%4]
        region(OBJ,pack([pointee]),pack([0]));region(SRC,b"test-source.cpp\0")
        if pointee:region(pointee,pattern(64,1))
        rd=wr=span(OBJ,8);args=[OBJ,filename,line]
        if pointee:
            event(0,pointee);event(1,pointee)
            checks[d["free_ref"]]=[SP-8,5,filename,line]
        inputs=[root,seed,0,pointee,filename,line]
        output=[0]
    elif group=="cache":
        src=OBJ if mode%4==0 else SRC
        dest=pattern(64,1);source=dest if src==OBJ else pattern(64,2)
        supplied0=dest[:16] if src==OBJ else pattern(16,3)
        supplied1=dest[16:40] if src==OBJ else pattern(24,4)
        want=supplied0+supplied1+source[40:56]+dest[56:]
        region(OBJ,dest,want)
        if src!=OBJ:region(src,source)
        rd=span(src+40,16);wr=span(OBJ+40,16)
        event(2,OBJ,src,ret=OBJ);event(3,OBJ+16,src+16,ret=OBJ+16)
        snapshots[2]=(OBJ,supplied0);snapshots[3]=(OBJ+16,supplied1)
        args=[OBJ,src];inputs=[root,seed,1,src,*dest,*source,*supplied0,*supplied1];output=[OBJ,*want]
    elif group=="destroy":
        count=512//stride;block=count*stride
        bases=[BUFFER+i*0x1000 for i in range(5)]
        start=[0,count-1,count//2,0,count-1,count//2,0,count-1][mode%8]
        n=[0,1,2,count,count+1,2*count,2*count+1,1][mode%8]
        if mode>=8:start=(start+count)% (2*count);n=min(n,4*count-start)
        assert start+n<5*count
        def iterator(i):
            q,rem=divmod(i,count);p=bases[q]
            return [p+rem*stride,p,p+block,MAP+8*q]
        first=iterator(start);last=iterator(start+n)
        region(FIRST,pack(first),pack(last));region(LAST,pack(last));region(MAP,pack(bases));region(ALLOC,pattern(16,1))
        rd=span(FIRST,8)|span(LAST,8)
        for i in range(start,start+n):
            event(4,ALLOC,iterator(i)[0]);rd|=span(FIRST+16,8);wr|=span(FIRST,8)
            if (i+1)%count==0:
                rd|=span(FIRST+8,8)|span(FIRST+24,8)|span(MAP+8*((i+1)//count),8);wr|=span(FIRST+8,24)
        args=[FIRST,LAST,ALLOC];inputs=[root,seed,2,stride,start,n,*bases,*first,*last];output=last
    else:
        count=512//stride;block=count*stride
        size=8+mode%4;lo=1+mode%2;hi=lo+1+mode%3
        bases=[BUFFER+i*0x1000 for i in range(size)];fresh=NEW+mode*0x1000
        assert size-hi>=2
        old_cur=bases[hi]+block-stride
        obj=[MAP,size,bases[lo],bases[lo],bases[lo]+block,MAP+8*lo,old_cur,bases[hi],bases[hi]+block,MAP+8*hi]
        want=obj[:];want[6:10]=[fresh,fresh,fresh+block,MAP+8*(hi+1)]
        want_map=bases[:];want_map[hi+1]=fresh
        src=pattern(stride,1);supplied=pattern(stride,2);before=pattern(stride,3)
        region(OBJ,pack(obj),pack(want));region(MAP,pack(bases),pack(want_map));region(SRC,src);region(old_cur,before,supplied);region(fresh,pattern(block,4))
        rd=span(OBJ,16)|span(OBJ+48,16)|span(OBJ+72,8)|span(MAP+8*(hi+1),8)
        wr=span(OBJ+48,32)|span(MAP+8*(hi+1),8)
        event(5,OBJ,count,0,fresh);event(6,OBJ,old_cur,SRC);snapshots[6]=(old_cur,supplied)
        args=[OBJ,SRC];inputs=[root,seed,3,stride,size,lo,hi,fresh,*obj,*bases,*before,*src,*supplied];output=[*want,*want_map,*supplied]
    intervals=sorted([(p-16,p+len(b)+16) for p,b in regions.items()]+[(STACK,SP),(STOP,STOP+4)])
    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    expected=events;events=[]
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
            if pc in checks:
                assert [uc.reg_read(regs[i]) for i in range(4)]==checks[pc]
                assert int.from_bytes(uc.mem_read(SP-8,8),"little")==pointee
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                ev=[k,pc,x,y if k in (2,3,4,5,6) else 0,z if k in (5,6) else 0,plan[5]]
                assert ev==plan
                if group=="delete":assert bytes(uc.mem_read(OBJ,8))==bytes(8)
                if k in snapshots:
                    dst,blob=snapshots[k];assert len(blob)==e["snapshot_size"]
                    assert dst==(x if k in (2,3) else y)
                    uc.mem_write(dst,blob)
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
    if group=="delete":
        assert trace.count(d["free_ref"])==bool(pointee) and bytes(u.mem_read(SP-8,8))==bytes(8)
    elif group=="cache":
        assert trace.count(d["space"])==trace.count(d["async_result"])==1
        assert u.reg_read(regs[0])==OBJ
    elif group=="destroy":
        assert trace.count(d["increment"])==n and trace.count(d["setnode"])==(start+n)//count-start//count
    else:assert trace.count(d["node"])==trace.count(d["setnode"])==trace.count(d["reserve"])==1
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert all(bytes(u.mem_read(p,len(b)))==final_regions[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs.extend([len(boundaries),*[x for _,e in sorted(boundaries.items()) for x in (e["kind"],e["body"]["va"])]])
    output.extend([len(events),*[x for e in events for x in e]])
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,trace=trace)


def generate(a):
    data=a.elf.read_bytes()
    native,rank=frontier.load(a.catalog,a.old_delta,a.delta,a.inspection)
    models,excluded=derive(data,rank,native,a.group);cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"container_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-container-frontier-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=frontier.RANK,source_delta_artifact=frontier.DELTA,group=a.group,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"container_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(accepted)==GROUPS[a.group][1] and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","old-delta","delta","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--group",choices=GROUPS,required=True)
    generate(p.parse_args())
