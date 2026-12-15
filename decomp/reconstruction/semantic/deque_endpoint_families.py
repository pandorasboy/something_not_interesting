#!/usr/bin/env python3
"""Original notification deque endpoint range insertion and node reservation.
Actual typed copy constructors, allocation-count and map-capacity arithmetic,
iterator and node traversal. Bounded successful typed allocator responses,
sufficient map slots, valid disjoint source, no middle insertion, map
reallocation, actual heap, unwind, terminal disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import deque_construction_families as dc
from deque_node_lifecycle import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,Cs,CS_ARCH_ARM64,CS_MODE_ARM,STACK,SP,STOP,MASK
from string_map_equality import sd,mc,pinned,sha,words
PARENT=16847926721
PARENT_SHA="bbc153a68a2db070df06935b5235469bced594799592844513f74deff6d8daa7"
PARENT_SUMMARY="a90f379984d38ba13d9804f4dc87b8094225a98a96ba32b67bd9ca6c955d644b"
ROWS=(
 (0x16066ec,0x163b844,0x166356c,0x167d894,0x167d928,0x168d184,0x168d2c4),
 (0x16299c4,0x1655b3c,0x1674838,0x1687ed8,0x1687f60,0x1694220,0x1694360),
 (0x163d5c4,0x1665568,0x167f200,0x168e13c,0x168e1c4,0x1698824,0x1698964),
 (0x16445d0,0x1668ca4,0x1680ebc,0x168fa30,0x168fac4,0x1699320,0x1699460),
 (0x1648c3c,0x166adc0,0x1682678,0x1690d20,0x1690db4,0x1699b44,0x1699c84),
 (0x16518c4,0x16714b8,0x16868a4,0x1693074,0x1693108,0x169aaf4,0x169ac34),
 (0x16587d4,0x167657c,0x1689574,0x16950c8,0x169515c,0x169b7b0,0x169b8f0),
 (0x1659758,0x167742c,0x168a358,0x1695ee4,0x1695f80,0x169c02c,0x169c16c),
 (0x165e5c8,0x167a824,0x168bcdc,0x16972b4,0x1697348,0x169c850,0x169c990),
)
CASES=32
OBJ=0x710100;IT=0x720100;OUT=IT+96;MAP=0x740100;SRCMAP=0x750100
SLOTS=12;SRCBLOCKS=4
CTRL=dc.CTRL
span=dc.span;pack=dc.pack;unpack=dc.unpack
def read(i):
    current,base,previous,rank,old=dc.read(i)
    raw=pinned(i/"frontier"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"frontier"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==184 and all(ledger[k]==v for k,v in previous.items())
    assert summary["verified_union_count"]==30431 and summary["delta_sha256"]==PARENT_SHA and summary["prior_delta_artifact"]==dc.PARENT
    assert sum(int(r["native_compiled_cases"]) for r in rows)==5888
    return current,base,ledger,rank,old
def derive(data,current,base,ledger,rank,old,inspection,previous,lane):
    assert sha(data)==mc.lift.SHA
    d,raws=dc.derive(data,current,base,previous,rank,old,inspection,lane)
    assert set(d["roots"])<=set(ledger)
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    hist={m["va"]:m for g in old["groups"] for m in g["members"]};hist.update({m["va"]:m for m in old["bounded_direct_dependencies"]})
    roots={v:k for k,v in enumerate(ROWS[lane])};ins,dispatch,aux,front,back,newfront,newback=ROWS[lane]
    assert not set(roots)&(base|set(ledger)|dc.prior.jd.EXCLUDED)
    bodies={b["va"]:b for b in d["bodies"]};calls=dict(d["calls"]);bindings={r["branch_va"]:r for r in d["bindings"]};dead=set(d["dead"])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    vptrs=d["vptrs"];boundaries={};visiting=set()
    def exact(v,raw_boundary=False):
        r=current[v];n,={x for x,_ in symbols[v]};assert r["defined_symbol"]=="1" and int(r["symbol_extent_bytes"])==n
        assert 4<=n<=1024 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n);body=dict(va=v,name=r["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw));es=[]
        inst=list(dis.disasm(raw,v));assert len(inst)*4==n
        for source in (saved,hist):
            if v in source:assert all(body[k]==source[v][k] for k in ("name","size","aliases","body_sha256"))
        for x in inst:
            off=x.address-v
            if not raw_boundary:
                assert x.mnemonic not in ("br","blr","adr")
                if x.mnemonic=="adrp":
                    assert v in (newfront,newback) and off==68
                    dead.update((v+68,v+72,v+76))
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:assert x.mnemonic=="b";continue
            rec=mc.STUBS.get(t)
            if rec is not None:
                assert words(image.file_bytes(t,16))==rec["words"]
                if rec["kind"]=="defined_plt":assert rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
            else:assert v in (newfront,newback) and off==76 and x.mnemonic=="bl" and t==0x17c03a0
            es.append(dict(offset=off,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[] if rec else next(e["aliases"] for e in saved[v]["edges"] if e["offset"]==off)))
        for source in (saved,hist):
            if v in source:assert es==source[v]["edges"],(hex(v),"rank edges")
        body["edges"]=es;return body,inst
    def visit(v,depth=0):
        if v in bodies:return
        assert depth<18 and v not in visiting and len(bodies)<200
        assert v in roots or v in base or v in ledger,(hex(v),"unmodeled dependency")
        body,inst=exact(v);visiting.add(v);name=body["name"]
        assert name.startswith(("std::","__gnu_cxx::","ubiservices::")) or " std::" in name,(hex(v),name)
        es={e["offset"]:e["binding"] for e in body["edges"]}
        if v==aux:active={80,128,140,148,220,296,312,320,392}
        elif v==newfront:active={24,36,80,100,120,164}
        elif v==newback:active={24,36,80,100,120,160}
        elif "::_M_reserve_map_at_" in name:active=set();assert len(es)==1
        else:active=set(es)
        assert active<=set(es)
        if "::_M_allocate_node()" in name:
            assert body["size"]==60 and set(es)=={24,40} and es[24]["symbol"]=="_ZSt16__deque_buf_sizem"
            assert inst[5].mnemonic=="mov" and inst[5].operands[1].imm==dc.ROWS[lane][9]
        for off,rec in es.items():
            site=v+off
            if off not in active:
                dead.add(site);continue
            assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            t=rec["target_va"];calls[site]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            if "::_M_allocate_node()" in name and off==40:
                tb,_=exact(t,True)
                specs=((0x16642e0,80,"Extension"),(0x1640d7c,72,"Extension"),(0x1643de0,72,"Extension"),(0x16648b0,80,"Extension"),(0x166ba94,80,"Growth"),(0x167218c,80,"Extension"),(0x1663d2c,80,"Growth"),(0x1672be4,100,"Final"),(0x16731c8,80,"Growth"))
                at,size,family=specs[lane]
                assert t==at and t in base and tb["size"]==size and tb["name"].startswith("ubiservices::ContainerAllocator<") and ">::allocate(unsigned long, void const*)" in tb["name"]
                assert current[t]["semantic_model"]=="Allocation"+family+"FamiliesModel::ContainerAllocate"
                boundaries[site]=dict(kind=0,body=tb,binding=rec)
            else:visit(t,depth+1)
        bodies[v]=body;visiting.remove(v)
    for v in roots:visit(v)
    def target(v,o):return next(e["binding"]["target_va"] for e in bodies[v]["edges"] if e["offset"]==o)
    assert target(ins,104)==dispatch and target(dispatch,108)==aux and target(aux,128)==front and target(aux,296)==back
    assert target(aux,220)==target(aux,392)==dc.ROWS[lane][0]
    assert bodies[front]["edges"][0]["binding"]["target_va"]==newfront and bodies[back]["edges"][0]["binding"]["target_va"]==newback
    assert len(boundaries)==1
    return dict(lane=lane,roots=roots,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),boundaries=sorted(boundaries.items()),dead=sorted(dead),vptrs=vptrs,smarts=d["smarts"])
def replay(d,root,kind,seed):
    lane=d["lane"];row=dc.ROWS[lane];stride,ptrs,scalars=row[9:];n=512//stride;sw=stride//8;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    front=kind in (3,5) or (kind<3 and mode<8)
    perm=list(range(SLOTS));perm=perm[3:]+perm[:3] if seed&1 else list(reversed(perm))
    blocks=[0x800100+0x2000*k for k in perm]
    srcblocks=[0xa00100+0x2000*k for k in ((2,0,3,1) if seed&1 else (1,3,0,2))]
    def it(k,source=False):
        j,i=divmod(k,n);p=(srcblocks if source else blocks)[j];return [p+i*stride,p,p+n*stride,(SRCMAP if source else MAP)+8*j]
    start=5*n+(mode*3+1)%n;finish=6*n+(mode*5+2)%n
    source=n+(mode*3)%n
    count=(0,1,2,n-1,n,n+1,n+2,2*n+1)[mode%8]
    assert source+count<SRCBLOCKS*n
    vacancy=start%n if front else n-1-finish%n
    requested=count if kind>=5 else max(0,count-vacancy)
    allocn=(requested+n-1)//n
    indices=[5-i if front else 6+i for i in range(1,allocn+1)]
    assert all(0<=j<SLOTS for j in indices)
    map0=[p if j in (5,6) else 0 for j,p in enumerate(blocks)];map1=map0[:]
    for j in indices:map1[j]=blocks[j]
    hdr=[MAP,SLOTS,*it(start),*it(finish)]
    iters=it(start if front else finish)+it(source,True)+it(source+count,True)+[0xa9a9a9a9a9a9a9a9]*4
    vp=bias+d["vptrs"][row[8]]["point"]
    initial=[];counts=[256,257,263,271,277,281]
    for j in range(SLOTS+SRCBLOCKS):
        for k in range(n):
            elem=[(seed*0x100000001+j*0x123456789+k*0x9e3779b9+q*0x71234567)&MASK for q in range(sw)]
            if j>=SLOTS or j in (5,6) and start<=j*n+k<finish:
                elem[1]=vp
                for off in ptrs:elem[off//8]=0 if mode in (0,7) or (k+j+off//8+mode)%4==0 else CTRL[(k+j+off//8+mode)%6]
            initial.extend(elem)
    regions={OBJ:pack(hdr),IT:pack(iters),MAP:pack(map0),SRCMAP:pack(srcblocks)}
    for j,p in enumerate(blocks+srcblocks):regions[p]=pack(initial[j*n*sw:(j+1)*n*sw])
    for p,c in zip(CTRL,counts):
        q=bytearray((seed+j*11)&255 for j in range(32));struct.pack_into("<I",q,8,c);regions[p]=bytes(q)
    want={p:bytearray(b) for p,b in regions.items()}
    want[MAP][:]=pack(map1);wr=set().union(*(span(MAP+8*j,8) for j in indices))
    rd=span(OBJ,80)|span(MAP,8*SLOTS);required=set()
    expected=[[0,OBJ,n,0,blocks[j]] for j in indices]
    constructed=count if kind<3 else 0
    dest=start-count if front else finish
    if kind<3:
        rd|=span(IT,96)|span(SRCMAP,8*SRCBLOCKS)
        off=16 if front else 48;wr|=span(OBJ+off,32);want[OBJ][off:off+32]=pack(it(start-count if front else finish+count))
        for k in range(count):
            sj,si=divmod(source+k,n);dj,di=divmod(dest+k,n)
            sp=srcblocks[sj];dp=blocks[dj];so=si*stride;do=di*stride
            assert dj in (5,6) or dj in indices
            wr|=span(dp+do+8,12);struct.pack_into("<QI",want[dp],do+8,vp,0)
            for off,size in [(x,4) for x in scalars]+[(x,8) for x in ptrs]+[(stride-8,8)]:
                required|=span(sp+so+off,size);wr|=span(dp+do+off,size)
                want[dp][do+off:do+off+size]=regions[sp][so+off:so+off+size]
            for off in ptrs:
                required|=span(dp+do+off,8)
                ptr,=struct.unpack_from("<Q",regions[sp],so+off)
                if ptr:
                    required|=span(ptr+8,4);wr|=span(ptr+8,4)
                    val,=struct.unpack_from("<I",want[ptr],8);struct.pack_into("<I",want[ptr],8,val+1)
    elif kind<5:
        wr|=span(OUT,32);want[IT][96:128]=pack(it(start-count if front else finish+count));rd|=span(OUT,32)
    rd|=required
    args=(OBJ,IT,IT+32,IT+64,0) if kind<3 else (OBJ,count,0) 
    # Map only the exact reachable closure, with exception and out-of-scope
    # middle/reallocation edges deliberately absent.
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]};allbounds=dict(d["boundaries"])
    active=set();todo=[root];bindings={};calls={};boundaries={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            site=t+e["offset"]
            if site not in allcalls:continue
            r=allbindings[allcalls[site]];calls[site]=r["branch_va"];bindings[r["branch_va"]]=r
            if site in allbounds:boundaries[site]=allbounds[site]
            else:todo.append(r["target_va"])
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
    for v in sorted(active):body(v,bodies[v]["words"])
    targets={}
    for site,e in boundaries.items():
        b=e["body"];v=b["va"]
        if v not in targets:body(v,b["words"][:1]);targets[v]=e
    for v,r in bindings.items():
        body(v,r["words"]);target=r["target_va"]
        assert slots.get(r["slot_va"],target)==target;slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    vptr_slots={}
    for v,p in d["vptrs"].items():
        if v in active:
            assert p["got"] not in slots;slots[p["got"]]=p["table"];vptr_slots[p["load"]]=p["got"];mem(bias+p["got"],(bias+p["table"]).to_bytes(8,"little"))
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
            if last[0] is not None:transition(last[0],pc,at)
            if at==STOP:u.emu_stop();return
            assert pc not in d["dead"]
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert e["body"]["va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                plan=expected[len(events)]
                assert k==plan[0]
                assert [x,y,z]==plan[1:4]
                result=plan[4]
                ev=[k,x,y,z,result];assert ev==plan;events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],result)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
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
    assert required<=reads<=rd and writes==wr,(sorted(required-reads),sorted(writes^wr))
    assert trace.count(root)==1
    if kind in (3,4):assert u.reg_read(regs[0])==OUT
    assert trace.count(row[8])==trace.count(dc.REF)==constructed
    assert trace.count(row[7])==constructed and trace.count(dc.PLACE)==constructed
    assert sum(trace.count(v) for v in d["smarts"])==constructed*len(ptrs)
    stores=[p["store"] for p in d["vptrs"].values()]
    assert [pc for pc in trace if pc in stores]==[d["vptrs"][dc.REF]["store"],d["vptrs"][row[8]]["store"]]*constructed
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings),*(span(bias+vptr_slots[p],8) for p in trace if p in vptr_slots))
    assert all(bytes(u.mem_read(p,len(b)))==want[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inp=[root,seed,kind,n,sw,int(front),start,finish,source,count,vp,len(ptrs),*ptrs,len(scalars),*scalars,OBJ,MAP,SRCMAP,*CTRL,*counts,*blocks,*srcblocks,*hdr,*map0,*iters,*initial]
    result=unpack(bytes(u.mem_read(OBJ,80)))+unpack(bytes(u.mem_read(MAP,8*SLOTS)))+unpack(bytes(u.mem_read(IT,128)))+[v for p in blocks+srcblocks for v in unpack(bytes(u.mem_read(p,n*stride)))]+[struct.unpack("<I",bytes(u.mem_read(p+8,4)))[0] for p in CTRL]+[len(events),*[v for e in events for v in e]]
    return dict(va=root,seed=seed,inputs=inp,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events)
def generate(a):
    current,base,ledger,rank,old=read(a.inputs);_,_,previous,_,_=dc.read(a.inputs);a.out.mkdir()
    inspection=json.loads(pinned(a.inputs/"inspect"/"deque-construction-inspection.json",dc.INSPECT_SHA))
    try:d=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,base,ledger,rank,old,inspection,previous,a.lane)
    except Exception:
        (a.out/"structural-failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"deque_endpoint_fixtures.txt").open("w") as f:
        f.write("gt403-deque-endpoint-v1\n")
        for v,k in sorted(d["roots"].items()):
            try:batch=[replay(d,v,k,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=dc.prior.jd.CATALOG,source_delta_artifact=PARENT,lane=a.lane,descriptor=d,models=models,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_endpoint_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==7 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=range(len(ROWS)),required=True);generate(p.parse_args())
