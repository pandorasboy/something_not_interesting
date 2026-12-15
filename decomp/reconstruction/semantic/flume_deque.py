#!/usr/bin/env python3
"""Actual FlumeLog deque range and full destruction with original String,
JsonWriter, Json, deleteArray and nonterminal SmartPtr release closures.
Only typed EalMemFree and deque node/map allocator deallocation boundaries;
no actual heap free, terminal refcount, unwind or concurrent mutation."""
import argparse,csv,json,pathlib,struct,traceback
import array_teardown as at
import auto_ptr_frontier_families as baseline
import member_ownership as mo
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16857720822
PARENT_SHA="393af9d93e71b8682617bdb8b36504555b6ac9fba25f96233af4b1ddae0b2d29"
PARENT_SUMMARY="6dfbd7843ad078b59cf5957eaf08ec26d90a2235745bdcd06622b9b1f46f02b5"
WRAPPER=0x15675f8;AUX=0x15be00c;FULL=0x151b170;RANGE=0x160f41c
ROOTS=(WRAPPER,AUX,FULL,RANGE)
TRAIT=0x16417f4;DESTROY=0x1567054
STRIDE=96;N=512//STRIDE;SW=STRIDE//8;CASES=32;MASK=(1<<64)-1
OBJ=0x710100;A=0x720100;B=0x730100;MAP=0x740100
BLOCKS=[0x800100+j*0x1000 for j in range(3)]
CTRL=[0x900100+j*0x1000 for j in range(6)]
HEAPS=[0xb00100+j*0x1000 for j in range(3*N)]
def pack(xs):return struct.pack("<"+"Q"*len(xs),*xs)
def unpack(b):return list(struct.unpack("<"+"Q"*(len(b)//8),b))
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==81 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==2592
    assert summary["verified_union_count"]==30629 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED
    assert all(ledger[v]["model"].startswith("ArrayTeardownModel::") for v in (at.FLUME,at.WRITER,at.ARRAYS[0]))
    assert set(ROOTS)<=defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert bs.digest(data)==mc.lift.SHA
    class PriorInputs:
        def __truediv__(self,k):return i/("prior187d" if k=="parent" else k)
    owned,raw,orecords=at.derive(PriorInputs())
    image,text,symbols=sd.setup(data)
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    def rows(r):
        out={m["va"]:m for g in r["groups"] for m in g["members"]}
        out.update({m["va"]:m for m in r["bounded_direct_dependencies"]});return out
    saved,hist=rows(rank),rows(old)
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    keys={WRAPPER:"e22e22dbe73ecb10872174e78e405685f7518d90de7437c89109b816e2730c71",FULL:"27a30cc9e9e2b1c316512d4ca50e6577be1cfec06aa4aa6ae0938b1658200679"}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    vptrs={at.WRITER:owned["writer"]["point"],at.JSON:owned["json"]["point"],mo.REF:owned["ref"]["point"]}
    skip={FULL:{96,104},at.FLUME:{56,64},at.WRITER:{92,112,120},at.JSON:{72,88,96},mo.REF:{48}}
    bodies={};bindings={};calls={};boundaries={};dead={bs.DECREF+60};visiting=set()
    def exact(v,boundary=False):
        n,={x for x,_ in symbols[v]};r=current[v]
        assert r["defined_symbol"]=="1" and int(r["symbol_extent_bytes"])==n
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n)
        if v in raw:assert raw[v]==b
        raw[v]=b
        record=dict(va=v,name=r["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=bs.digest(b),words=words(b))
        for source in (saved,hist):
            if v in source:assert all(record[k]==source[v][k] for k in ("name","size","aliases","body_sha256"))
        instr=list(dis.disasm(b,v));assert len(instr)*4==n
        es=[]
        for x in instr:
            if x.mnemonic in ("br","blr"):
                assert v==bs.DECREF and x.address==v+60 and x.mnemonic=="blr"
            if x.mnemonic in ("adr","adrp"):
                assert x.mnemonic=="adrp" and (boundary or (v==at.WRITER and x.address-v in (20,44)) or (v in vptrs and x.address-v==vptrs[v]["store_offset"]-12))
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:assert x.mnemonic=="b";continue
            rec=mc.STUBS[t]
            assert rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
            es.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        for source in (saved,hist):
            if v in source:assert es==source[v]["edges"],(hex(v),"rank edges")
        record["edges"]=es
        if v in keys:
            g=keys[v];assert v in {m["va"] for m in groups[g]["members"]}
            ws=[int(w,16) for w in record["words"]]
            for e in es:ws[e["offset"]//4]&=0xfc000000
            assert bs.digest(struct.pack("<"+"I"*len(ws),*ws))==g
        return record,instr
    def visit(v,depth=0):
        if v in bodies:return
        assert depth<20 and v not in visiting and len(bodies)<100
        assert v in base or v in ledger or v in ROOTS,(hex(v),"unmodeled dependency")
        b,ins=exact(v);visiting.add(v)
        name=b["name"]
        assert any(x in name for x in ("std::","__gnu_cxx::","ubiservices::")),(hex(v),name)
        if "::_S_buffer_size(" in name:
            assert b["size"]==28 and ins[2].mnemonic=="mov" and ins[2].operands[1].imm==STRIDE,(hex(v),[(x.mnemonic,x.op_str) for x in ins])
        if "ubiservices::Atomic::exchange<" in name:assert b["body_sha256"]==bs.EXCHANGE_SHA
        if v==bs.DECREF:assert b["body_sha256"]==bs.DECREF_SHA
        skipped=skip.get(v,set());assert skipped<={e["offset"] for e in b["edges"]}
        for e in b["edges"]:
            off=e["offset"];rec=e["binding"];t=rec["target_va"];site=v+off
            if off in skipped:
                assert rec["symbol"] in ("_Unwind_Resume","_ZN11ubiservices10RootObjectdlEPv") or (v in (FULL,at.FLUME,at.WRITER,at.JSON) and t in (0x156758c,at.WRITER,at.JSON,mo.REF))
                dead.add(site);continue
            calls[site]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            tn=current[t]["name"]
            if t==at.FREE:
                assert v==at.FREE_REF and off==32 and rec==owned["free"]["binding"]
                boundaries[site]=dict(kind=0,body=owned["free"],binding=rec,first_word=words(raw[t][:4])[0])
            elif ">::deallocate(void*, unsigned long)" in tn and tn.startswith("ubiservices::ContainerAllocator<"):
                tb,_=exact(t,boundary=True)
                assert t in base and tb["size"]==56 and current[t]["semantic_model"]=="AllocatorFamiliesModel::DeallocateWrapper"
                assert ("::_M_deallocate_map(" in name and off==48) or ("::_M_deallocate_node(" in name and off==44)
                boundaries[site]=dict(kind=3 if "::_M_deallocate_map(" in name else 1,body=tb,binding=rec,first_word=tb["words"][0])
            else:visit(t,depth+1)
        bodies[v]=b;visiting.remove(v)
    for v in ROOTS:visit(v)
    def targets(v):return [e["binding"]["target_va"] for e in bodies[v]["edges"]]
    assert targets(WRAPPER)==[0x151ad30,0x151ad30,AUX]
    assert targets(AUX)==[0x160f400,0x15675e4,RANGE,0x15675e4,RANGE,0x15675e4,RANGE,0x15675e4,RANGE]
    assert targets(RANGE)==[0x164181c,TRAIT] or (len(targets(RANGE))==2 and targets(RANGE)[1]==TRAIT and "::__addressof(" in bodies[targets(RANGE)[0]]["name"])
    assert bodies[RANGE]["size"]==80 and targets(TRAIT)==[DESTROY] and targets(DESTROY)==[at.FLUME]
    assert targets(at.FLUME)==[mo.STRING,at.WRITER,at.WRITER,0x17dde6c]
    assert set(vptrs)<=set(bodies)
    return dict(roots=list(ROOTS),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),boundaries=sorted(boundaries.items()),dead=sorted(dead),vptrs=vptrs,source=owned["writer"]["source"],source_bytes=owned["writer"]["source_bytes"],free=owned["free"])
def fixture(v,seed,d):
    kind=ROOTS.index(v);mode=seed//2;bias=0x40000000+((seed&1)<<32);n=N;sw=SW
    ranges=((0,0),(2,3),(3,4),(n-1,n-1),(n-2,n),(n-1,n+1),(n-3,n+3),(n-2,2*n+2),(n-1,2*n),(0,n-1),(n+1,n+3),(2*n+1,2*n+2),(n+2,n+2),(n-2,2*n+1),(n-1,n),(2*n,2*n+2))
    lo,hi=ranges[mode]
    if kind==3:
        b=mode%3;k=(mode//3)%n;lo=b*n+k;hi=lo+min(n-k,(mode//2)%5)
    def it(i):
        j,k=divmod(i,n);return [BLOCKS[j]+k*STRIDE,BLOCKS[j],BLOCKS[j]+n*STRIDE,MAP+8*j]
    initobj=[MAP,3,*it(lo),*it(hi)] if kind!=3 else [MAP,3,*it(0),*it(0)]
    regions={OBJ:pack(initobj),A:pack(it(lo) if kind!=3 else it(0)),B:pack(it(hi) if kind!=3 else it(0)),MAP:pack(BLOCKS)}
    vp=bias+d["vptrs"][at.WRITER]["point"];jp=bias+d["vptrs"][at.JSON]["point"];ref=bias+d["vptrs"][mo.REF]["point"]
    initial=[];count=[2,3,7,5,11,13];arrays=[]
    for j in range(3*n):
        row=[(seed*0x100000001+j*0x9e3779b9+k*0x71234567)&MASK for k in range(sw)]
        row[1]=vp;row[2]=jp
        for off,group in ((80,0),(32,1)):
            k=group*3+(j+mode)%3;p=0 if (j+mode+group)%4==0 else CTRL[k]
            row[off//8]=p
            if p:count[k]+=1
        off=(8,16,32,64)[(j+mode)%4];cnt=(0,1,2,7)[(j+mode//2)%4];ptr=0 if (j+mode)%3==0 else HEAPS[j]+off
        row[7]=ptr;arrays.append([HEAPS[j],off,cnt])
        payload=bytearray((seed+j*13+k*7)&255 for k in range(128));sd.put(payload,off-8,cnt,4);sd.put(payload,off-4,off,4);regions[HEAPS[j]]=bytes(payload)
        initial.extend(row)
    for j,p in enumerate(BLOCKS):regions[p]=pack(initial[j*n*sw:(j+1)*n*sw])
    for p,c in zip(CTRL,count):
        q=bytearray((seed+j*11)&255 for j in range(32));sd.put(q,8,c,4);regions[p]=bytes(q)
    want={p:bytearray(b) for p,b in regions.items()}
    rd=set();wr=set();planned=[];elements=[];smart=[];dec=[];stores=[];array_args=[];array_ref=[];loops=0;live_arrays=0
    if kind==0:rd=span(A,32)|span(B,32)
    elif kind==1:
        rd=span(A,8)|span(A+24,8)|span(B,8)|span(B+24,8)
        if lo//n!=hi//n:rd|=span(A+16,8)|span(B+8,8)
    elif kind==2:rd=span(OBJ,80)
    if kind!=3:
        for j in range(lo//n+1,hi//n):rd|=span(MAP+8*j,8)
    order=list(range(lo,hi)) if kind==3 or lo//n==hi//n else list(range((lo//n+1)*n,(hi//n)*n))+list(range(lo,(lo//n+1)*n))+list(range((hi//n)*n,hi))
    for j in order:
        block,k=divmod(j,n);p=BLOCKS[block];o=k*STRIDE;elem=p+o;elements.append(elem)
        for field in (80,32):
            rd|=span(elem+field,8);wr|=span(elem+field,8);smart.append(elem+field)
            q=initial[j*sw+field//8];sd.put(want[p],o+field,0,8)
            if q:
                dec.append(q);rd|=span(q+8,4);wr|=span(q+8,4)
                c=sd.get(want[q],8,4);assert c>=2;sd.put(want[q],8,c-1,4)
        # Exact member order is String first, writer stores and array, then Json.
        stores.extend([[elem+8,vp],[elem+16,jp],[elem+16,ref]])
        wr|=span(elem+8,16);sd.put(want[p],o+8,vp,8);sd.put(want[p],o+16,ref,8)
        rd|=span(elem+56,8);wr|=span(elem+56,8);sd.put(want[p],o+56,0,8)
        array_args.append([elem+56,bias+at.SOURCE,127])
        if initial[j*sw+7]:
            heap,off,cnt=arrays[j];rd|=span(heap+off-8,8);planned.append([0,heap,0,0]);array_ref.append([6,bias+at.SOURCE,127,heap]);loops+=cnt;live_arrays+=1
    if kind==2:
        for j in range(lo//n,hi//n+1):rd|=span(MAP+8*j,8);planned.append([1,OBJ,BLOCKS[j],n])
        planned.append([3,SP-0x70-0x28,MAP,3])
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]};allbounds=dict(d["boundaries"])
    active=set();todo=[v];bindings={};calls={};boundaries={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            site=t+e["offset"]
            if site not in allcalls:continue
            rec=allbindings[allcalls[site]];calls[site]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            if site in allbounds:boundaries[site]=allbounds[site]
            else:todo.append(rec["target_va"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();events=[];returns=[STOP];last=[None];bad=[];resume=[None];actual_elements=[];actual_smart=[];actual_dec=[];actual_stores=[];actual_args=[];actual_ref=[];released=set();current_array=[0]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(t,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+t,raw)
        for x in dis.disasm(raw,t):
            assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=t
    for t in sorted(active):body(t,bodies[t]["words"])
    targets={}
    for site,e in boundaries.items():
        t=e["binding"]["target_va"]
        if t not in targets:
            # Boundary identities are proved by exact symbol/hash/PLT;
            # map the original first instruction at the entry only.
            mem(bias+t,int(e["first_word"],16).to_bytes(4,"little"));targets[t]=e
    for t,r in bindings.items():
        body(t,r["words"]);q=r["target_va"]
        assert slots.get(r["slot_va"],q)==q;slots[r["slot_va"]]=q
    vptr_slots={}
    for t,p in d["vptrs"].items():
        if t in active:
            assert p["got"] not in slots;slots[p["got"]]=p["table"];vptr_slots[t+p["store_offset"]-8]=p["got"]
    for s,t in slots.items():mem(bias+s,(bias+t).to_bytes(8,"little"))
    mem(bias+d["source"],bytes(d["source_bytes"]))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    args=(OBJ,A,B,OBJ) if kind<2 else (OBJ,) if kind==2 else (BLOCKS[lo//n]+(lo%n)*STRIDE,BLOCKS[lo//n]+(hi-lo//n*n)*STRIDE,OBJ)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,addr,size,val,_):
        s=span(addr,size)
        if s&released:return fail(("access_after_release",k,addr,size))
        if STACK<=addr and addr+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",addr,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:
            writes.update(s)
            if [addr,val&MASK] in stores:actual_stores.append([addr,val&MASK])
        else:fail(("unexpected_access",k,addr,size))
    def transition(prev,pc,addr):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and addr==returns.pop()
        elif op=="br":
            rec=bindings[owners[prev]];assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
        else:assert pc==prev+4 and owners.get(pc)==owners[prev]
    def step(uc,addr,size,_):
        pc=addr-bias
        try:
            assert size==4 and (pc in code or pc in targets or addr==STOP)
            if last[0] is not None:transition(last[0],pc,addr)
            if addr==STOP:u.emu_stop();return
            assert pc not in d["dead"]
            if pc==at.FLUME:
                arg=uc.reg_read(regs[0]);assert arg==elements[len(actual_elements)];actual_elements.append(arg)
            if pc in (mo.SMARTS[0],mo.SMARTS[2]):
                arg=uc.reg_read(regs[0]);assert arg==smart[len(actual_smart)];actual_smart.append(arg)
            if pc==bs.DECREF:
                arg=uc.reg_read(regs[0]);assert arg==dec[len(actual_dec)];actual_dec.append(arg)
            if pc==at.ARRAYS[0]:
                arg=[uc.reg_read(regs[0]),uc.reg_read(regs[1]),uc.reg_read(regs[2])&0xffffffff]
                assert arg==array_args[len(actual_args)];actual_args.append(arg)
                current_array[0]=int.from_bytes(uc.mem_read(arg[0],8),"little")
            if pc==at.HEADER:assert current_array[0] and uc.reg_read(regs[0])==current_array[0]
            if pc==at.FREE_REF:
                x=[uc.reg_read(regs[i]) for i in range(4)]
                assert x[:]==[uc.reg_read(ac.UC_ARM64_REG_SP)+0x30,6,bias+at.SOURCE,127]
                ptr=int.from_bytes(uc.mem_read(x[0],8),"little")
                assert int.from_bytes(uc.mem_read(actual_args[-1][0],8),"little")==0
                arg=[6,bias+at.SOURCE,127,ptr];assert arg==array_ref[len(actual_ref)];actual_ref.append(arg)
            if pc==at.ARRAYS[0]+152 and current_array[0]:
                # The original freeMemory wrapper has cleared the temporary local handle.
                assert int.from_bytes(uc.mem_read(uc.reg_read(ac.UC_ARM64_REG_SP)+0x30,8),"little")==0
            if pc in targets:
                site=returns[-1]-bias-4;e=boundaries[site];r=e["binding"];k=e["kind"]
                assert r["target_va"]==pc and trace[-4:]==list(range(r["branch_va"],r["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+r["slot_va"] and uc.reg_read(regs[17])==addr and uc.reg_read(regs[30])==returns[-1]
                x,y,z=(uc.reg_read(regs[i]) for i in range(3))
                ev=[0,x,0,0] if k==0 else [k,x,y,z]
                assert ev==planned[len(events)],(ev,planned[len(events)])
                if k==0:
                    assert actual_ref[-1][3]==x;released.update(span(x,128))
                else:
                    assert actual_elements==elements and actual_smart==smart and actual_dec==dec
                    released.update(span(y,z*(STRIDE if k==1 else 8)))
                events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+v
    for _ in range(len(planned)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=100000)
        assert not bad,(hex(v),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert events==planned and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(sorted(reads^rd),sorted(writes^wr))
    assert actual_elements==elements and actual_smart==smart and actual_dec==dec and actual_stores==stores and actual_args==array_args and actual_ref==array_ref
    assert trace.count(at.ARRAYS[0]+72)==loops and trace.count(at.ARRAYS[0]+88)==loops+live_arrays
    assert trace.count(at.HEADER)==trace.count(at.FREE_REF)==live_arrays and trace.count(bs.DECREF)==trace.count(bs.DEC)==len(dec)
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings),*(span(bias+vptr_slots[p],8) for p in trace if p in vptr_slots))
    assert all(bytes(u.mem_read(p,len(b)))==want[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    inputs=[v,seed,kind,n,sw,lo,hi,vp,ref,OBJ,MAP,SP,*BLOCKS,*CTRL,*count,*initobj,*initial,*[x for a in arrays for x in a]]
    result=unpack(bytes(u.mem_read(OBJ,80)))+[x for p in BLOCKS for x in unpack(bytes(u.mem_read(p,n*STRIDE)))]+[sd.get(bytes(u.mem_read(p,32)),8,4) for p in CTRL]+[len(events),*[x for e in events for x in e],len(actual_elements),*actual_elements,loops]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events,elements=actual_elements,smart=actual_smart,dec=actual_dec,vptr_stores=actual_stores,array_args=actual_args,free_ref_arguments=actual_ref)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"flume_deque_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"flume_deque_fixtures.txt").open("w") as f:
        f.write("gt403-flume-deque-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"flume_deque_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==4 and len(cases)==128 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
