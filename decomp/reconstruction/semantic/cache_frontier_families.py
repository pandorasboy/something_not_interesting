#!/usr/bin/env python3
"""Actual cache construction, suffix-only clearing, validity, scoped lock and
clock arithmetic. Successful synthetic pthread and clock boundaries only.
No compaction of live entries, terminal release, unwind or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import deque_endpoint_families as de
from deque_node_lifecycle import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,Cs,CS_ARCH_ARM64,CS_MODE_ARM,STACK,SP,STOP,MASK
from string_map_equality import sd,mc,pinned,sha,words
import refcounted_base_destructors as rb
PARENT=16849305170
PARENT_SHA="2afc56271ca8ea0de111f9ceaec042c049c07f1ff507d947eb8b88b1dc8b48d7"
PARENT_SUMMARY="b6f5131b4e274fc86f2509a6baadb58b4e4bb1474da705710e851c325ac09057"
INSPECT_SHA="19ddb6ce1e07e71f8ff495062652586617d3103ac8abb186fe06fff7868c3836"
jd=de.dc.prior.jd
ROWS=(
 (0x152c3fc,0x15313e0,0x157b330,56,16),(0x152bfb0,0x15314b4,0x157fa18,64,24),
 (0x152c08c,0x1531588,0x157a5c8,64,24),(0x152c168,0x153165c,0x157ae20,64,24),
 (0x152c320,0x1531730,0x1579bf4,56,16),(0x152c4d8,0x1531804,0x157b91c,56,16),
 (0x152c5b4,0x15318d8,0x157be58,56,16),(0x152c690,0x15319ac,0x157c9bc,56,16),
 (0x152c76c,0x1531a80,0x157d9d4,56,16),(0x152c848,0x1531b54,0x157e924,56,16),
 (0x153a800,0x153ae34,0x158c7b0,56,16),(0x15429d0,0x1543140,0x159453c,48,8),
 (0x1548c6c,0x1549214,0x159aba4,56,16),(0x1550dd8,0x155214c,0x15a46b0,48,8),
 (0x1550eb4,0x1552220,0x15a427c,48,8),(0x152c244,0x157ffe8,0x15801a0,56,16),
 (0x1557974,0x15ad40c,0x15ad5c4,56,16),
)
SHARED=(0x1432e24,0x1409eb8,0x1409e74)
ROOTS={v:k for row in ROWS for k,v in enumerate(row[:3])}|{v:k+3 for k,v in enumerate(SHARED)}
CLOSURE_ONLY={0x152d54c,0x152dcd0,0x15308c4,0x15d19ac,0x15d1bb0,0x15d1db4,0x15e5564,0x15f557c,0x15f5788}
CASES=32
OBJ=0x710100;ENT=0x720100;CTRL=0x730100;N=7;CS=OBJ+32
IMPORTS=("pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init","pthread_mutex_lock","pthread_mutex_unlock","clock_gettime","clock_getres")
span=de.span;pack=de.pack;unpack=de.unpack
def read(i):
    current,base,previous,rank,old=de.read(i)
    raw=pinned(i/"frontieri"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"frontieri"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==247 and all(ledger[k]==v for k,v in previous.items())
    assert summary["verified_union_count"]==30494 and summary["delta_sha256"]==PARENT_SHA and summary["prior_delta_artifact"]==de.PARENT
    assert sum(int(r["native_compiled_cases"]) for r in rows)==7904
    return current,base,ledger,rank,old
def derive(data,current,base,ledger,rank,old,inspection,lane):
    assert sha(data)==mc.lift.SHA==inspection["elf_sha256"] and inspection["coverage_credit"]==0
    assert len(ROOTS)==54 and not set(ROOTS)&(base|set(ledger)|jd.EXCLUDED)
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    hist={m["va"]:m for g in old["groups"] for m in g["members"]};hist.update({m["va"]:m for m in old["bounded_direct_dependencies"]})
    inspected={m["va"]:m for m in inspection["bodies"]}
    roots={v:ROOTS[v] for v in (ROWS[lane][:3] if lane<len(ROWS) else SHARED)}
    ctor,clear,pred,stride,ao=ROWS[lane] if lane<len(ROWS) else (0,0,0,56,16)
    assert set(roots)<=set(inspected)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    proof=rb.Proof(image,text,symbols,old,current)
    bodies={};bindings={};calls={};dead=set();visiting=set();slots={};vptrs={};indirect={};literal={};descs={}
    def bindslot(slot,target):
        assert slots.get(slot,target)==target
        slots[slot]=target
    def visit(v):
        if v in bodies:return
        assert v not in visiting and v in inspected and v in base|set(ledger)|set(ROOTS)|CLOSURE_ONLY,(hex(v),current[v]["name"])
        visiting.add(v);m=inspected[v];name=m["name"];size=m["size"]
        assert current[v]["name"]==name and current[v]["defined_symbol"]=="1"
        assert {n for n,_ in symbols[v]}=={size} and sorted(n for _,n in symbols[v])==m["aliases"]
        assert size%4==0 and 4<=size<=2048 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        raw=image.file_bytes(v,size);assert sha(raw)==m["body_sha256"]
        ins=list(dis.disasm(raw,v));assert [[x.address-v,x.mnemonic,x.op_str] for x in ins]==m["asm"]
        for q in (saved.get(v),hist.get(v)):
            if q:assert all(q[k]==m[k] for k in ("name","size","aliases","body_sha256"))
        expected={e["offset"]:e for e in m["edges"]}
        skip=set()
        if v==ctor:skip={96,104}
        elif v==clear:skip={188,196}
        elif v==pred:skip={180}
        elif "::_M_erase(" in name and size in (176,184):skip={88,104}
        elif "std::__remove_if" in name and size==216:skip={132,144,156,164}
        elif "::~CacheEntry()" in name and size==72:skip={48,56}
        elif "::~AsyncResultInternal()" in name and size==68:skip={56}
        elif "::~AsyncResult()" in name and size==112:skip={72,88,96}
        elif v==0x143d608:skip=set(expected)-{40,52,188}
        assert skip<=set(expected)
        dead.update(v+x for x in skip)
        for x in ins:
            off=x.address-v;op=x.mnemonic
            if op in ("b","bl"):
                target=x.operands[0].imm
                if v<=target<v+size:continue
                e=expected.pop(off);rec=mc.STUBS[target]
                assert e["target"]==target and e["binding"]==rec
                assert words(image.file_bytes(target,16))==rec["words"]
                if off in skip:continue
                calls[v+off]=target;bindings[target]=rec
                if rec["target_va"]:
                    assert rec["kind"]=="defined_plt" and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
                    bindslot(rec["slot_va"],rec["target_va"]);visit(rec["target_va"])
                else:
                    assert rec["symbol"] in IMPORTS
                    bindslot(rec["slot_va"],0x3000000+16*IMPORTS.index(rec["symbol"]))
            elif op=="adrp":
                nxt=ins[off//4+1];page=x.operands[1].imm
                if v==ctor or v==0x1432c04:
                    assert off==60 and nxt.mnemonic=="add"
                    addr=page+nxt.operands[2].imm
                    assert text[3]<=v and not image.overlaps_reloc(addr,1)
                    image.file_bytes(addr,1);descs[v]=addr
                else:
                    assert nxt.mnemonic=="ldr"
                    slot=page+nxt.operands[1].mem.disp
                    if v==clear:
                        assert off==116 and image.defined_function(rb.relocation(image,slot),set(symbols))[0]==pred
                        bindslot(slot,pred);visit(pred)
                    else:
                        assert name.endswith("()") and "::~AsyncResult" in name and off in (16,20)
                        p=rb.exact_pointer(image,slot,proof.vt)
                        assert p and p["binding"]!="external_symbol_identity"
                        owner=name.rsplit("::~",1)[0];t=proof.tables[owner]
                        assert t["vtable_symbol"]==p["symbol"] and t["rtti_evidence"]!="null_rtti"
                        assert image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8)
                        assert t["address_point"]==t["vtable_va"]+16
                        assert any(z["target_va"]==v for z in t["slots"].values())
                        bindslot(slot,t["vtable_va"]);vptrs[v]={"point":t["address_point"],"rtti":"_ZTI"+p["symbol"][4:]}
            elif op=="blr":
                if v==0x1226754:assert off==60;dead.add(v+off)
                else:
                    assert size==56 and "_Iter_pred<" in name and off==36 and x.op_str=="x19" and pred
                    indirect[v+off]=pred
            elif op=="ldr" and len(x.operands)==2 and x.operands[1].type==2:
                addr=x.operands[1].imm
                assert v==SHARED[1] and addr==0x1409f70 and off in (64,84)
                blob=image.file_bytes(addr,8)
                assert struct.unpack("<d",blob)==(1e9,) and not image.overlaps_reloc(addr,8)
                literal[addr]=blob.hex()
        assert not expected
        visiting.remove(v);bodies[v]=dict(va=v,name=name,size=size,body_sha256=m["body_sha256"],words=words(raw),aliases=m["aliases"],edges=m["edges"])
    for v in roots:visit(v)
    if clear:
        chain=[v for v in vptrs if "::~AsyncResultInternal()" in bodies[v]["name"]]
        assert len(chain)==1 and len(vptrs)==3
        outer=chain[0];typed=next(v for v in vptrs if "::~AsyncResult()" in bodies[v]["name"])
        assert proof.path(vptrs[outer]["rtti"],vptrs[typed]["rtti"]) and proof.path(vptrs[typed]["rtti"],vptrs[0x143d608]["rtti"])
        entry_dtor=[v for v in bodies if "::~CacheEntry()" in bodies[v]["name"]]
        assert len(entry_dtor)==1
    else:outer=0;entry_dtor=[]
    return dict(lane=lane,roots=roots,bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),dead=sorted(dead),slots=sorted(slots.items()),vptrs=vptrs,indirect=sorted(indirect.items()),literal=sorted(literal.items()),descs=descs,outer=outer,entry_dtor=entry_dtor,pred=pred,stride=stride,ao=ao)
def replay(d,root,kind,seed):
    stride=d["stride"];ao=d["ao"];bias=0x40000000+((seed&1)<<32);mode=seed//2
    count=(0,1,2,3,4,5,6,7)[mode%8];action=mode%3
    if kind==2:count=1
    sec=(0,1,2,9)[mode%4];ns=(100,200,300,400)[mode%4];res=(1,2,4,10,20,25,100,1000)[mode%8]
    freq=1000000000//res;now=int(float(sec*1000000000+ns)*1e9/float(freq))
    cut=0 if action==0 else (mode//3)%(count+1) if action==1 else count
    if kind!=1:cut=count
    basepoint=bias+d["vptrs"].get(0x143d608,{}).get("point",0)
    outerpoint=bias+d["vptrs"].get(d["outer"],{}).get("point",0)
    desc=bias+d["descs"].get(root,0);opaque=0x65430000|seed
    header=bytearray([0xa3]*96)
    struct.pack_into("<QQQ",header,8,ENT,ENT+count*stride,ENT+N*stride)
    data=bytearray([0xb6]*(N*stride));ctrl=bytearray([0xc7]*(N*3*128))
    def cp(j,t):return CTRL+(j*3+t)*128
    epochs=[];states=[];ptrs=[]
    for j in range(N):
        off=j*stride
        # Invalid entries must be a suffix; all predicate comparison paths
        # appear across seeds. Nonzero references survive every decrement.
        invalid=j>=cut if kind==1 else bool(mode&1)
        state=(3,4)[j%2] if invalid else (0,1,2,5)[(mode+j)%4]
        epoch=now+(j%3) if invalid else now-1 if (mode+j)%2 and now else now
        if kind==2:
            state=(0,1,2,3,4,5,3,4)[mode%8]
            epoch=now+1 if mode%3==0 else now if mode%3==1 else now-1
        impl=cp(j,0);value=cp(j,1) if (mode+j)%3 else 0;key=cp(j,2) if ao>8 and (mode+j)%2 else 0
        struct.pack_into("<QQQ",data,off+ao,outerpoint,impl,value)
        struct.pack_into("<Q",data,off+ao+32,epoch)
        if ao>8:struct.pack_into("<Q",data,off+8,key)
        else:struct.pack_into("<Q",data,off,1)
        for t in range(3):struct.pack_into("<I",ctrl,(j*3+t)*128+8,4+j+t)
        struct.pack_into("<I",ctrl,j*3*128+24,state);struct.pack_into("<Q",ctrl,j*3*128+104,0)
        epochs.append(epoch);states.append(state);ptrs.append((impl,value,key))
    regions={OBJ:bytes(header),ENT:bytes(data),CTRL:bytes(ctrl)}
    want={p:bytearray(b) for p,b in regions.items()}
    rd=set();wr=set();required=set();events=[];visits=[];destroyed=[]
    def allow(p,n):rd.update(span(p,n))
    def store(addr,fmt,value):
        n=struct.calcsize(fmt);p=next(p for p,b in want.items() if p<=addr and addr+n<=p+len(b))
        struct.pack_into(fmt,want[p],addr-p,value);wr.update(span(addr,n))
    def clocks():return [[6,1,sec,ns],[7,1,0,res]]
    if kind==0:
        for i in (8,16,24):store(OBJ+i,"<Q",0)
        store(OBJ+80,"<Q",desc)
        # Opaque pthread write is synthetic, not an original store.
        struct.pack_into("<I",want[OBJ],36,opaque)
        events=[[1,0,0,0],[2,1,0,0],[3,CS+4,opaque,0]]
        args=(OBJ,)
    elif kind==1:
        events=[[4,CS+4,0,0]]
        args=(OBJ,action);allow(OBJ+8,24)
        if action==1:
            for j in range(count):
                visits.append(ENT+j*stride);events+=clocks();p=ENT+j*stride+ao
                allow(p+32,8);required.update(span(p+32,8))
                if epochs[j]>=now:allow(p+8,8);allow(ptrs[j][0]+24,4)
        if action==0 or action==1 and cut<count:
            store(OBJ+16,"<Q",ENT+cut*stride)
            for j in range(cut,count):
                p=ENT+j*stride;destroyed.append(p)
                store(p+ao,"<Q",basepoint)
                for off,ptr in ((ao+16,ptrs[j][1]),(ao+8,ptrs[j][0]))+(((8,ptrs[j][2]),) if ao>8 else ()):
                    allow(p+off,8);required.update(span(p+off,8));store(p+off,"<Q",0)
                    if ptr:
                        allow(ptr+8,4);required.update(span(ptr+8,4))
                        val=struct.unpack_from("<I",want[CTRL],ptr-CTRL+8)[0];store(ptr+8,"<I",val-1)
                allow(ptrs[j][0]+104,8)
        events.append([5,CS+4,0,0])
    elif kind==2:
        args=(ENT,);events=clocks();visits=[ENT]
        allow(ENT+ao+32,8);required.update(span(ENT+ao+32,8))
        if epochs[0]>=now:allow(ENT+ao+8,8);allow(ptrs[0][0]+24,4)
    elif kind==3:
        args=(OBJ,CS);store(OBJ,"<Q",CS);allow(OBJ,8);events=[[4,CS+4,0,0]]
    else:args=();events=clocks() if kind==4 else [[7,1,0,res]]
    # Exact reachable executable code; only checked PLT endpoints and the
    # single relocation-backed typed predicate callback are permitted.
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]};alls=dict(d["slots"]);allind=dict(d["indirect"])
    active=set();todo=[root];bindings={};calls={};indirect={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for site,target in allcalls.items():
            if not t<=site<t+bodies[t]["size"]:continue
            calls[site]=target;r=allbindings[target];bindings[target]=r
            if r["target_va"]:todo.append(r["target_va"])
        for site,target in allind.items():
            if t<=site<t+bodies[t]["size"]:indirect[site]=target;todo.append(target)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();got_events=[];raw_events=[];returns=[STOP];last=[None];bad=[];resume=[None];got_visits=[];got_destroyed=[]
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
    for v,r in bindings.items():
        body(v,r["words"])
        if not r["target_va"]:
            target=alls[r["slot_va"]];targets[target]=r["symbol"]
            mem(bias+target,b"\xc0\x03\x5f\xd6");code[target]=("ret","");owners[target]=target
    for slot,target in alls.items():mem(bias+slot,pack([bias+target]))
    for addr,blob in d["literal"]:mem(bias+addr,bytes.fromhex(blob))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in alls),*(span(bias+a,8) for a,_ in d["literal"]))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:
                # The original clock returns an unspecified padding word;
                # no semantic result or branch may depend on it.
                padding=span(uc.reg_read(regs[29])+56,8)
                if not (uc.reg_read(ac.UC_ARM64_REG_PC)==bias+SHARED[1]+164 and s-stack_writes<=padding):fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        else:fail(("unexpected_access",k,at,size,hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias)))
    def transition(prev,pc,at):
        op,args=code[prev]
        if op in ("b","bl"):
            assert pc==int(args[1:],0)
            if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
            if op=="bl":returns.append(bias+prev+4)
        elif op=="ret":assert returns and at==returns.pop()
        elif op=="br":
            rec=bindings[owners[prev]]
            assert prev==rec["branch_va"]+12 and pc==alls[rec["slot_va"]]
        elif op=="blr":
            assert pc==indirect[prev];returns.append(bias+prev+4)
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
            if pc==d["pred"]:got_visits.append(uc.reg_read(regs[0]))
            if pc in d["entry_dtor"]:got_destroyed.append(uc.reg_read(regs[0]))
            if pc in targets:
                site=returns[-1]-bias-4;rec=bindings[calls[site]]
                assert targets[pc]==rec["symbol"] and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at and uc.reg_read(regs[30])==returns[-1]
                x,y=uc.reg_read(regs[0]),uc.reg_read(regs[1]);fp=uc.reg_read(regs[29]);k=IMPORTS.index(rec["symbol"])+1
                raw_events.append([k,site,x,y])
                if k==1:
                    assert site==0x1432d24+24 and x==fp+40
                    uc.mem_write(x,bytes(4));stack_writes.update(span(x,4));ev=[1,0,0,0]
                elif k==2:
                    assert site==0x1432d24+36 and x==fp+40 and y==1 and bytes(uc.mem_read(x,4))==bytes(4)
                    uc.mem_write(x,struct.pack("<I",1));stack_writes.update(span(x,4));ev=[2,1,0,0]
                elif k==3:
                    assert site==0x1432d24+48 and x==CS+4 and y==fp+40 and bytes(uc.mem_read(y,4))==struct.pack("<I",1)
                    uc.mem_write(x,struct.pack("<I",opaque));ev=[3,x,opaque,0]
                elif k in (4,5):
                    assert x==CS+4;ev=[k,x,0,0]
                else:
                    assert x==1 and site==(SHARED[1]+20 if k==6 else SHARED[2]+16) and y==fp+(40 if k==6 else 16)
                    a,b=(sec,ns) if k==6 else (0,res)
                    uc.mem_write(y,pack([a,b]));stack_writes.update(span(y,16));ev=[k,1,a,b]
                assert len(got_events)<len(events) and ev==events[len(got_events)]
                got_events.append(ev)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                uc.reg_write(regs[0],0);resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    next_pc=bias+root
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(next_pc,STOP+4,count=100000)
        assert not bad,(hex(root),seed,bad,trace[-10:])
        if resume[0] is None:break
        next_pc=resume[0]
    assert got_events==events and got_visits==visits and got_destroyed==destroyed,(got_events,got_visits,got_destroyed)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and u.reg_read(ac.UC_ARM64_REG_SP)==SP
    assert all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    assert required<=reads<=rd and writes==wr,(sorted(required-reads),sorted(writes^wr))
    assert trace.count(root)==1
    assert all(bytes(u.mem_read(p,len(b)))==want[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert all(bytes(u.mem_read(bias+a,8))==pack([bias+t]) for a,t in alls.items())
    ret=(int(epochs[0]>=now and states[0] in (3,4)) if kind==2 else now if kind==4 else freq if kind==5 else 0)
    actual=u.reg_read(regs[1 if kind==4 else 0]) if kind>=2 and kind!=3 else 0
    assert actual==ret,(actual,ret)
    inp=[root,seed,kind,stride,ao,count,action,sec,ns,res,OBJ,ENT,CTRL,desc,opaque,basepoint,*unpack(regions[OBJ]),*unpack(regions[ENT]),*unpack(regions[CTRL])]
    result=[actual,*unpack(bytes(u.mem_read(OBJ,96))),*unpack(bytes(u.mem_read(ENT,N*stride))),*unpack(bytes(u.mem_read(CTRL,N*3*128))),len(got_events),*[v for e in got_events for v in e],len(got_visits),*got_visits,len(got_destroyed),*got_destroyed]
    return dict(va=root,seed=seed,inputs=inp,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=raw_events)
def generate(a):
    current,base,ledger,rank,old=read(a.inputs);a.out.mkdir()
    inspection=json.loads(pinned(a.inputs/"cacheinspect"/"cache-frontier-inspection.json",INSPECT_SHA))
    try:d=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,base,ledger,rank,old,inspection,a.lane)
    except Exception:
        (a.out/"structural-failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"cache_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-cache-frontier-v1\n")
        for v,k in sorted(d["roots"].items()):
            try:batch=[replay(d,v,k,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=jd.CATALOG,source_delta_artifact=PARENT,lane=a.lane,descriptor=d,models=models,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"cache_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==3 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=range(18),required=True);generate(p.parse_args())
