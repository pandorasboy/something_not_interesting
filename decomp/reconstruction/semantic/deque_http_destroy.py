#!/usr/bin/env python3
"""Full original HttpEntityBuffer and HttpBuffer deque destruction.
Execute exact begin/end, range, trivial typed allocator destroy, base
cleanup and node traversal. Only node/map deallocation is a typed
nonthrowing synthetic boundary. No actual freeing, unwind or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import deque_job_destroy as jd
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from string_map_equality import sd,mc,pinned,sha,words
from deque_node_lifecycle import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,Cs,CS_ARCH_ARM64,CS_MODE_ARM,STACK,SP,STOP,MASK
PARENT=16855170219
PARENT_SHA="a6d2bd36ec628597337356d756b55f5a16055be880ea32ac82d77e417938cf3c"
PARENT_SUMMARY="6e980d72007027c340f30ee68824d266435afdfe68f743551b4cb4b7d5f488f1"
ROWS=(
 (0x1564768,0x15bb180,0x1518818,0,0,16,(),0),
 (0x1596ec0,0x15e7c0c,0x1545270,0,0,16,(),0),
)
GROUPS=(jd.GROUP,"","27a30cc9e9e2b1c316512d4ca50e6577be1cfec06aa4aa6ae0938b1658200679","d6c5acb7d18196eb46dd87a227e32545dae5750692ec08f8882595acdffe7ebb","e0d02f9916ab1b9fd24af7a600e7982a696daf30c95f94e8dee07f5272632c8c")
MEMBERS={0x16aa8dc,0x16abb88,0x16aa660}
CASES=32
OBJ=0x710100;A=0x720100;B=0x730100;MAP=0x740100
BLOCKS=[0x800100+j*0x1000 for j in range(3)]
CTRL=[0x900100+j*0x1000 for j in range(3)]
def span(a,n):return set(range(a,a+n))
def pack(x):return struct.pack("<"+"Q"*len(x),*x)
def unpack(b):return list(struct.unpack("<"+"Q"*(len(b)//8),b))
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==54 and set(ledger)<=defined-base
    assert sum(int(x["native_compiled_cases"]) for x in rows)==1728
    assert summary["verified_union_count"]==30602 and summary["delta_sha256"]==PARENT_SHA
    assert summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&jd.EXCLUDED
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    assert old["elf_sha256"]==mc.lift.SHA and old["coverage_credit"]==0
    return current,base,ledger,rank,old
def derive(data,current,base,ledger,rank,old,lane):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    hist={m["va"]:m for g in old["groups"] for m in g["members"]};hist.update({m["va"]:m for m in old["bounded_direct_dependencies"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    wrapper,aux,full,erase,clear,stride,ptrs,member=ROWS[lane]
    kinds={v:k for k,v in enumerate((wrapper,aux,full,erase,clear)) if v}
    if member in MEMBERS:kinds[member]=5
    new={v:k for v,k in kinds.items() if v not in base and v not in ledger}
    assert new and not set(new)&jd.EXCLUDED
    assert new=={full:2} and {wrapper,aux}<=base
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    proof=rb.Proof(image,text,symbols,old,current) if member else None
    vptrs={}
    for v in (member,rb.REF) if member else ():
        r=saved.get(v) or hist[v];raw=proof.exact(r);ao=16 if len(raw) in (60,68) else 20
        vptrs[v]=proof.vptr(r,raw,ao,ao+4)
    if member:assert proof.path(vptrs[member]["rtti"],vptrs[rb.REF]["rtti"])
    bodies={};bindings={};calls={};boundaries={};dead=[];visiting=set()
    allowed_unmodeled=set(kinds)|MEMBERS
    def exact(v,boundary=False):
        n,={x for x,_ in symbols[v]};r=current[v]
        assert r["defined_symbol"]=="1" and int(r["symbol_extent_bytes"])==n
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n)
        b=dict(va=v,name=r["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw))
        for source in (saved,hist):
            if v in source:assert all(b[k]==source[v][k] for k in ("name","size","aliases","body_sha256"))
        instr=list(dis.disasm(raw,v));assert len(instr)*4==n
        edges=[]
        for x in instr:
            if x.mnemonic in ("br","blr"):
                assert v==bs.DECREF and x.address==v+60 and x.mnemonic=="blr"
                dead.append(v+60)
            if x.mnemonic in ("adr","adrp"):assert (v in vptrs or boundary) and x.mnemonic=="adrp"
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:assert x.mnemonic=="b";continue
            rec=mc.STUBS[t]
            assert rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        for source in (saved,hist):
            if v in source:assert edges==source[v]["edges"],(hex(v),"rank edges")
        b["edges"]=edges
        if v in kinds and kinds[v]<5 and kinds[v]!=1:
            g=GROUPS[kinds[v]]
            if v in new:
                assert v in {m["va"] for m in groups[g]["members"]}
            else:
                # The already modeled HTTP wrappers predate the rank's
                # candidate list. Still verify the complete original shape.
                assert v==wrapper and v in base and current[v]["machine_lift"]=="bulk_closed_local_binding"
            ws=[int(w,16) for w in b["words"]]
            for e in edges:ws[e["offset"]//4]&=0xfc000000
            assert sha(struct.pack("<"+"I"*len(ws),*ws))==g,(hex(v),"skeleton mismatch",sha(struct.pack("<"+"I"*len(ws),*ws)),g)
        return b,instr
    def visit(v,depth=0):
        if v in bodies:return
        assert depth<15 and v not in visiting and len(bodies)<100
        assert v in base or v in ledger or v in allowed_unmodeled,(hex(v),"unmodeled dependency")
        b,instr=exact(v);visiting.add(v)
        name=b["name"]
        assert any(x in name for x in ("std::","__gnu_cxx::","ubiservices::")),(hex(v),name)
        if "::_S_buffer_size(" in name:
            assert b["size"]==28 and instr[2].mnemonic=="mov" and instr[2].operands[1].imm==stride
        if "ubiservices::Atomic::exchange<" in name:
            assert b["body_sha256"]==bs.EXCHANGE_SHA
        if v==bs.DECREF:assert b["body_sha256"]==bs.DECREF_SHA
        if v==full:skip={96,104}
        elif v==rb.REF:skip={48}
        elif v==member:skip={56} if b["size"]==68 else {72,88,96} if b["size"]==112 else {84,104,120,128}
        else:skip=set()
        assert skip<={e["offset"] for e in b["edges"]}
        for e in b["edges"]:
            off=e["offset"];rec=e["binding"];t=rec["target_va"];site=v+off
            if off in skip:
                assert rec["symbol"] in ("_Unwind_Resume","_ZN11ubiservices10RootObjectdlEPv","_ZdlPv") or t in (rb.REF,0x12267ec) or (v==full and off==96 and t==b["edges"][4]["binding"]["target_va"])
                dead.append(site);continue
            calls[site]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            tn=current[t]["name"]
            if ">::deallocate(void*, unsigned long)" in tn and tn.startswith("ubiservices::ContainerAllocator<"):
                tb,_=exact(t,boundary=True)
                assert t in base and tb["size"]==56 and current[t]["semantic_model"]=="AllocatorFamiliesModel::DeallocateWrapper"
                assert ("::_M_deallocate_map(" in name and off==48) or ("::_M_deallocate_node(" in name and off==44)
                boundaries[site]=dict(kind=3 if "::_M_deallocate_map(" in name else 1,body=tb,binding=rec)
            else:visit(t,depth+1)
        bodies[v]=b;visiting.remove(v)
    for v in kinds:visit(v)
    w=bodies[wrapper];a=bodies[aux]
    assert [e["binding"]["target_va"] for e in w["edges"]][2]==aux
    assert len(a["edges"])==9
    targets=[e["binding"]["target_va"] for e in a["edges"]]
    buf,alloc,ran=targets[:3];assert targets==[buf,alloc,ran,alloc,ran,alloc,ran,alloc,ran]
    assert bodies[ran]["size"]==80 and "std::_Destroy<" in bodies[ran]["name"]
    assert current[ran]["machine_lift"]=="bulk_closed_local_binding"
    trait=bodies[ran]["edges"][1]["binding"]["target_va"];destroy=bodies[trait]["edges"][0]["binding"]["target_va"]
    element=destroy
    assert element==(0x1564fa4,0x1562600)[lane]
    assert current[element]["defined_symbol"]=="1" and current[element]["machine_lift"]=="generated"
    assert bodies[element]["size"]==20 and not bodies[element]["edges"]
    assert [int(w,16) for w in bodies[element]["words"]]==[0xd10043ff,0xf90007e0,0xf90003e1,0x910043ff,0xd65f03c0]
    if member:assert bodies[element]["edges"][0]["binding"]["target_va"]==member
    smarts={v for v,b in bodies.items() if b["name"].startswith("ubiservices::SmartPtr<") and "::~SmartPtr()" in b["name"]}
    assert bool(smarts)==bool(ptrs)
    # Verify original typed closure is reached, not a synthetic destructor.
    assert len(smarts)<=1
    assert all(current[v]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose" for v in smarts)
    return dict(lane=lane,roots=new,wrapper=wrapper,aux=aux,range=ran,element=element,smarts=sorted(smarts),member=member,vptrs=vptrs,
        bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),boundaries=sorted(boundaries.items()),dead=sorted(set(dead)))
def replay(d,root,kind,seed):
    lane=d["lane"];_,_,_,_,_,stride,ptrs,member=ROWS[lane];n=512//stride;sw=stride//8;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    ranges=((0,0),(2,3),(3,4),(n-1,n-1),(n-2,n),(n-1,n+1),(n-3,n+3),(n-2,2*n+2),(n-1,2*n),(0,n-1),(n+1,n+3),(2*n+1,2*n+2),(n+2,n+2),(n-2,2*n+1),(n-1,n),(2*n,2*n+2))
    lo,hi=ranges[mode];assert 0<=lo<=hi<3*n
    cut=lo+(hi-lo)//2 if kind==3 else lo
    if kind==5:lo=mode%(3*n);hi=lo+1;cut=lo
    start=cut if kind==3 else lo
    def it(i):
        j,k=divmod(i,n);return [BLOCKS[j]+k*stride,BLOCKS[j],BLOCKS[j]+n*stride,MAP+8*j]
    initobj=[MAP,3,*it(lo),*it(hi)]
    regions={OBJ:pack(initobj),A:pack(it(cut)),B:pack(it(hi)),MAP:pack(BLOCKS)}
    vp=bias+d["vptrs"][member]["point"] if member else 0
    finalvp=bias+d["vptrs"][rb.REF]["point"] if member else 0
    initial=[];count=[2,3,7]
    for j in range(3*n):
        row=[(seed*0x100000001+j*0x9e3779b9+k*0x71234567)&MASK for k in range(sw)]
        if member:row[1]=vp
        for p in ptrs:
            v=0 if mode in (0,3,12) or (j+p//8+mode)%4==0 else CTRL[(j+p//8+mode)%3]
            row[p//8]=v
            if v:count[CTRL.index(v)]+=1
        initial.extend(row)
    for j,p in enumerate(BLOCKS):regions[p]=pack(initial[j*n*sw:(j+1)*n*sw])
    for p,c in zip(CTRL,count):
        q=bytearray((seed+j*11)&255 for j in range(32));struct.pack_into("<I",q,8,c);regions[p]=bytes(q)
    want={p:bytearray(b) for p,b in regions.items()}
    rd=set();wr=set();expected=[];released=set()
    if kind==0:rd=span(A,32)|span(B,32)
    elif kind==1:
        rd=span(A,8)|span(A+24,8)|span(B,8)|span(B+24,8)
        if start//n!=hi//n:rd|=span(A+16,8)|span(B+8,8)
    elif kind==2:rd=span(OBJ,80)
    elif kind==3:rd=span(A,32)|span(OBJ+48,32)
    elif kind==4:rd=span(OBJ+16,64)
    if kind!=5:
        for j in range(start//n+1,hi//n):rd|=span(MAP+8*j,8)
    if kind==2:
        for j in range(lo//n,hi//n+1):rd|=span(MAP+8*j,8);expected.append([1,OBJ,BLOCKS[j],n])
        expected.append([3,SP-0x70-0x28,MAP,3])
    if kind in (3,4):
        for j in range(start//n+1,hi//n+1):rd|=span(MAP+8*j,8);expected.append([1,OBJ,BLOCKS[j],n])
        wr|=span(OBJ+48,32);want[OBJ][48:80]=pack(it(start))
    order=list(range(start,hi)) if start//n==hi//n or kind==5 else list(range((start//n+1)*n,(hi//n)*n))+list(range(start,(start//n+1)*n))+list(range((hi//n)*n,hi))
    elem_events=[];smart_events=[];dec_events=[]
    for j in order:
        block,k=divmod(j,n);p=BLOCKS[block];off=k*stride
        elem_events.append(p+off+(8 if kind==5 else 0))
        if member:wr|=span(p+off+8,8);struct.pack_into("<Q",want[p],off+8,finalvp)
        for o in ptrs:
            at=p+off+o;smart_events.append(at);rd|=span(at,8);wr|=span(at,8);struct.pack_into("<Q",want[p],off+o,0)
            q=initial[j*sw+o//8]
            if q:
                dec_events.append(q);rd|=span(q+8,4);wr|=span(q+8,4)
                c,=struct.unpack_from("<I",want[q],8);assert c>=2;struct.pack_into("<I",want[q],8,c-1)
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]};allbounds=dict(d["boundaries"])
    active=set();todo=[root];bindings={};calls={};boundaries={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            site=t+e["offset"]
            if site not in allcalls:continue
            b=allbindings[allcalls[site]];calls[site]=b["branch_va"];bindings[b["branch_va"]]=b
            if site in allbounds:boundaries[site]=allbounds[site]
            else:todo.append(b["target_va"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None];elements=[];smart=[];dec=[]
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
    for v in sorted(active):body(v,bodies[v]["words"])
    targets={}
    for site,e in boundaries.items():
        b=e["body"];v=b["va"]
        if v not in targets:body(v,b["words"][:1]);targets[v]=e
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
    vptr_slots={}
    for v,p in d["vptrs"].items():
        if v in active:
            assert p["got"] not in slots;slots[p["got"]]=p["table"];vptr_slots[v+p["store_offset"]-8]=p["got"]
    for s,t in slots.items():mem(bias+s,(bias+t).to_bytes(8,"little"))
    for v,b in regions.items():mem(v-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(OBJ,A,B,OBJ) if kind<2 else (OBJ,A) if kind==3 else (elem_events[0],) if kind==5 else (OBJ,)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if s&released:fail(("access_after_release",k,at,size));return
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
            assert pc not in d["dead"]
            if pc==d["element"]:elements.append(uc.reg_read(regs[1]))
            if pc in d["smarts"]:smart.append(uc.reg_read(regs[0]))
            if pc==bs.DECREF:dec.append(uc.reg_read(regs[0]))
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)];assert [k,x,y,z]==plan,([k,x,y,z],plan)
                assert elements==elem_events and smart==smart_events and dec==dec_events
                events.append([k,x,y,z]);released.update(span(y,z*(stride if k==1 else 8)))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],0);resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(expected)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=100000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==expected and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(sorted(reads^rd),sorted(writes^wr))
    assert trace.count(root)==1 and elements==elem_events and smart==smart_events and dec==dec_events,(elements,elem_events,smart,smart_events,dec,dec_events)
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings),*(span(bias+vptr_slots[p],8) for p in trace if p in vptr_slots))
    assert all(bytes(u.mem_read(p,len(b)))==want[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[root,seed,kind,n,sw,lo,hi,cut,int(bool(member)),finalvp,len(ptrs),*ptrs,OBJ,MAP,SP,*BLOCKS,*CTRL,*count,*initobj,*initial]
    result=unpack(bytes(u.mem_read(OBJ,80)))+[x for p in BLOCKS for x in unpack(bytes(u.mem_read(p,n*stride)))]+[struct.unpack("<I",bytes(u.mem_read(p+8,4)))[0] for p in CTRL]+[len(events),*[x for e in events for x in e],len(elements),*elements]
    return dict(va=root,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,elements=elements,smart=smart,dec=dec)
def generate(a):
    current,base,ledger,rank,old=read(a.inputs);a.out.mkdir()
    try:
        d=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,base,ledger,rank,old,a.lane)
    except Exception:
        (a.out/"deque_http_destroy_structural_failure.txt").write_text(traceback.format_exc())
        raise
    cases=[];models=[];rejected=[]
    with (a.out/"deque_http_destroy_fixtures.txt").open("w") as f:
        f.write("gt403-deque-http-destroy-v1\n")
        for v,k in d["roots"].items():
            try:batch=[replay(d,v,k,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,lane=a.lane,descriptor=d,models=models,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_http_destroy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==len(d["roots"]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=range(len(ROWS)),required=True);generate(p.parse_args())
