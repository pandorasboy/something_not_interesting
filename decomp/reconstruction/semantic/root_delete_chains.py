#!/usr/bin/env python3
"""RootObject operator delete and concrete CriticalSection auto_ptr teardown.
Original stack-local freeMemory reference reset and allocator accounting;
null or live 56-byte synthetic storage, exact no-write CriticalSection D1/D2.
No pthread lifetime, arbitrary pointee destruction, real heap or contention."""
from allocator_families import *
import allocator_families as af
import trivial_copy_forwarders as tc
import critical_section_constructors as cs
ROOT_DELETE=0x1436b50
CRITICAL_DTOR=0x1432c58
AUTO=0x1512b78
SOURCE=0x187d7e0
GROUP="b23ecc4ecf3f38781c6e8be61f517268f949ac04aec4e7cb16aa9a2cd9cfd661"
EXPECTED={
 ROOT_DELETE:(48,"98b762a50ac46dbebe30239ee7a1f0f60d29d9c3365c6bf8b0b9393f638b1a8b"),
 CRITICAL_DTOR:(16,"d53e8c59aa22c23dbfc99dd98e5e02cf4ba052a2905b2991bfe1edff9c0b9efa"),
 AUTO:(60,"94da98cd6c0204bfb2daf0b921afa3b871066556532f1ac7266b48f4e3300a46")}
def canonical(v):return json.loads(json.dumps(v))
def derive(data,rank,prior,extra,native,inspection,mutex):
    image,base,oldrows,raw,edges,slots,bindings,proof=af.derive(data,rank,prior,extra)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    assert canonical(cs.ji.scan(data,rank,native))==inspection
    assert mutex["elf_sha256"]==lift.SHA and not mutex["rejected"] and {m["va"] for m in mutex["models"]}=={cs.CRITICAL,cs.MUTEX}
    deps={r["va"]:r for r in inspection["bodies"]};desc={};rows={}
    def bind(r,off,symbol,target):
        va=r["va"];e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec==stubs[e["target"]] and rec["kind"]=="defined_plt" and rec["symbol"]==symbol and rec["target_va"]==target
        w,=struct.unpack_from("<I",raw[va],off);assert e["kind"]=="call" and w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        at=rec["branch_va"];stub=image.file_bytes(at,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        raw[at]=stub;bindings[at]=rec;edges[va+off]=at
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==target
        slots[rec["slot_va"]]=target
        return rec
    for v,(size,sha) in EXPECTED.items():
        r=deps[v];assert r["size"]==size and r["body_sha256"]==sha and {s for s,_ in symbols[v]}=={size}
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size) and sorted(a for _,a in symbols[v])==r["aliases"]
        raw[v]=image.file_bytes(v,size);assert digest(raw[v])==sha and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[v])]
        assert native[v]["name"]==r["name"] and native[v]["defined_symbol"]=="1"
        if v==CRITICAL_DTOR:
            assert native[v]["machine_lift"]=="generated" and not r["edges"] and r["aliases"] and all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"])
            continue
        assert not native[v]["machine_lift"] and not native[v]["semantic_model"]
        rows[v]=r
    r=deps[ROOT_DELETE];assert len(r["edges"])==1
    rd=bind(r,36,"_ZN11ubiservices10freeMemoryIvEEvRPT_14eal_mem_optypePKcj",REF)
    aw,lw=struct.unpack_from("<II",raw[ROOT_DELETE],16)
    assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000002
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((ROOT_DELETE+16)&~4095)+(imm<<12)+((lw>>10)&4095)==SOURCE and image.segment(SOURCE,1)
    assert base[REF]["kind"]==4 and native[REF]["semantic_model"]=="AllocatorFamiliesModel::FreeReference" and native[F]["semantic_model"]=="AllocatorFamiliesModel::Free"
    desc[ROOT_DELETE]=dict(auto=False,source_address=SOURCE,reference=rd)
    r=deps[AUTO];assert len(r["edges"])==2 and all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"])
    cd=bind(r,36,"_ZN11ubiservices15CriticalSectionD1Ev",CRITICAL_DTOR)
    dl=bind(r,44,"_ZN11ubiservices10RootObjectdlEPv",ROOT_DELETE)
    ws=list(struct.unpack("<15I",raw[AUTO]));ws[9]&=0xfc000000;ws[11]&=0xfc000000
    assert digest(struct.pack("<15I",*ws))==GROUP
    desc[AUTO]=dict(auto=True,source_address=SOURCE,destructor=cd,delete=dl,reference=rd)
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert len(g["members"])==35
    excluded=[dict(va=r["va"],name=r["name"],body_sha256=r["body_sha256"],reason="different_unproved_concrete_destructor_closure") for r in g["members"] if r["va"]!=AUTO]
    assert len(excluded)==34
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=3;mode=seed//2;alloc=False;auto=d["auto"]
    size=56 if mode>=2 else 0
    align=(8,16,8,16,32,64,8,8)[mode];category=(17,0xffffffff,33,42,0xfffffffb,91,7,0x80000000)[mode];typ=0 if kind==0 else 3+mode
    wide=size+(1<<32 if mode in (1,5) else 0);total=24+align+size
    success=alloc and mode>=3;active=mode>=2;reentrant=mode in (4,6)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(16))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if not alloc and active:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
    inputptr=ptr if not alloc and active else 0;put(handle,0,inputptr)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[]
    def event(id,x,y=0,z=0,r=0):events.append((id,x,y,z,r))
    if active:
        event(1,bias+MUTEX)
        if alloc:
            event(2,total,r=heap if success else 0)
            if success:
                event(3,header,0,24,header)
                for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(expected[HEAP],header-HEAP+off,val,n)
                wr|=span(header,24);rd|=span(bias+G,32);wr|=span(bias+G,24)
                for off,inc in ((0,1),(8,1),(16,size)):put(expected[bias+G],off,get(g,off)+inc)
        else:
            rd|=span(header,8)|span(bias+G,8)|span(bias+G+24,8);wr|=span(bias+G,8)
            put(expected[bias+G],0,get(g,0)-1)
        if success or not alloc:
            rd|=span(header+8,4)|span(COUNTER+36,1)
            if reentrant:
                rd|=span(COUNTER+32,4);wr|=span(COUNTER+32,4);put(expected[COUNTER],32,get(counter,32,4)+(total-24)*(1 if alloc else -1),4)
            else:
                rd|=span(header+12,8)|span(COUNTER+56,8)|span(NODE+16,8)|span(NODE+32,4)|span(NODE+40,8)
                wr|=span(COUNTER+36,1)|span(NODE+40,8);put(expected[NODE],40,get(node,40)+size*(1 if alloc else -1))
        if not alloc:event(4,heap)
        event(5,bias+MUTEX)
    if auto:rd|=span(HANDLE,8)
    args=[HANDLE if auto else inputptr]
    # Isolated original instruction execution; only permitted roots/core/PLT
    # are executable. No raw image mapping or external allocator execution.
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owner={};ep={};slot_bytes=set();stack_writes=set();reads=set();writes=set();slot_reads=set();trace=[];actual_events=[];bad=[];freed=set();links=[STOP];last=[None]
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    for p,b in regions.items():mem(p,b)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    # Only current root + common dependency code, not other family members.
    for p in sorted(CORE|{va,ROOT_DELETE,CRITICAL_DTOR}|set(bindings)):
        b=raw[p];mem(bias+p,b)
        for i,(word,) in enumerate(struct.iter_unpack("<I",b)):code[p+4*i]=word;owner[p+4*i]=p
    for p,value in slots.items():mem(bias+p,(bias+value).to_bytes(8,"little"));slot_bytes|=span(bias+p,8)
    for p,rec in bindings.items():
        if rec["kind"]=="import_plt":
            q=0x23000000+p;mem(bias+q,b"\xc0\x03\x5f\xd6");ep[q]=rec;code[q]=0xd65f03c0
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+i+seed for i in range(19,30)}
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(regs[30],STOP)
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if s&freed:return fail(("post_free",hex(at),n))
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",hex(at),n))
            return
        if k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s);return
        allow=wr if k==UC_MEM_WRITE else rd
        if not s<=allow:return fail(("unexpected_access",k,hex(at),n,hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias)))
        (writes if k==UC_MEM_WRITE else reads).update(s)
    def insn(uc,at,n,_):
        pc=at-bias
        if pc not in code or n!=4 or pc in FORBIDDEN:return fail(("forbidden_pc",hex(pc)))
        w=code[pc];prev=last[0]
        if prev is not None:
            pw=code[prev]
            if pw&0x7c000000==0x14000000:
                target=prev+4*lift.sign_value(pw&0x3ffffff,26)
                if pc!=target or (pw&0x80000000 and edges.get(prev)!=target):return fail(("direct_edge",hex(prev),hex(pc)))
                if pw&0x80000000:links.append(bias+prev+4)
            elif pw==0xd65f03c0:
                if not links or at!=links.pop():return fail(("return",hex(prev),hex(pc)))
            elif pw&0xfffffc1f==0xd61f0000:
                p=owner[prev];rec=bindings.get(p)
                if not rec or prev!=p+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_edge",hex(prev),hex(pc)))
            else:
                op=lift.decode(pw)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_edge",hex(prev),hex(pc)))
                elif pc!=prev+4:return fail(("nonsequential",hex(prev),hex(pc)))
        trace.append(pc);last[0]=pc
        if pc in (ROOT_DELETE,CRITICAL_DTOR,F):
            if uc.reg_read(regs[0])!=inputptr:return fail(("receiver",hex(pc),seed))
        if pc==REF:
            local=SP-(0x30 if auto else 0)-8
            if not (uc.reg_read(regs[0])==local and uc.reg_read(regs[1])==5 and uc.reg_read(regs[2])==bias+d["source_address"] and uc.reg_read(regs[3])==0x2a and local in stack_writes and get(bytes(uc.mem_read(local,8)),0)==inputptr):return fail(("free_forward",seed))
        if pc==ROOT_DELETE+40:
            local=SP-(0x30 if auto else 0)-8
            if get(bytes(uc.mem_read(local,8)),0)!=0:return fail(("local_reference_not_cleared",seed))
        if pc not in ep:return
        rec=ep[pc];lr=uc.reg_read(regs[30]);site=lr-bias-4
        if site not in IMPORTS or IMPORTS[site][1:]!=(rec["symbol"],rec["branch_va"]) or trace[-5:-1]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("import_identity",hex(pc),hex(site)))
        if len(actual_events)>=len(events):return fail(("extra_import",site))
        id,x,y,z,r=events[len(actual_events)]
        if id!=IMPORTS[site][0] or uc.reg_read(regs[0])!=x:return fail(("import_argument",id,x,uc.reg_read(regs[0])))
        if id==3:
            if (uc.reg_read(regs[1]),uc.reg_read(regs[2]))!=(y,z) or not span(x,z)<=wr:return fail(("memset_arguments",x,y,z))
            uc.mem_write(x,bytes(z));writes.update(span(x,z))
        if id==4:freed.update(span(heap,total))
        actual_events.append((id,x,y,z,r));uc.reg_write(regs[0],r)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,insn)
    u.emu_start(bias+va,STOP,count=8192)
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events
    deletes=1 if not auto or active else 0
    destructors=int(auto and active)
    assert trace.count(ROOT_DELETE)==trace.count(REF)==trace.count(F)==deletes
    assert trace.count(CRITICAL_DTOR)==destructors
    if destructors:assert trace.index(CRITICAL_DTOR)<trace.index(ROOT_DELETE)
    assert bytes(u.mem_read(HANDLE,16))==bytes(handle)
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc in (0x1401118,0x1401128,0x14011a0,0x14011b0):expected_slots|=span(bias+0x1df9270,8)
        if pc in (0x1401134,0x1401144):expected_slots|=span(bias+0x1dfc260,8)
        if pc in (0x1401154,0x1401164):expected_slots|=span(bias+0x1dfd400,8)
        if pc in (0x1401b04,0x1401cc0):expected_slots|=span(bias+0x1dff458,8)
    assert slot_reads==expected_slots
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in expected.items())
    result=ptr if success else 0
    if alloc:assert u.reg_read(regs[0])==result
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e],destructors,deletes]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,destructor_calls=destructors,delete_calls=deletes,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA)
    prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA)
    extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    inspection=load_json(a.dependencies/"job-game-dependency-inspection.json",cs.INSPECT_SHA)
    mutex=load_json(a.mutex/"critical-section-constructors-evidence.json","5699e57981741a4a7569ffdb3777369ab5fcfc0b6ace57978af75734b40a5440")
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,tc.current_catalog(a.catalog),inspection,mutex)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"root_delete_chains-fixtures.txt").open("w") as f:
        f.write("gt403-root-delete-chains-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="RootDeleteChainsModel::"+("DestroyCriticalOwner" if d["auto"] else "Delete"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=INSPECTION,dependency_artifact=16629053523,mutex_artifact=16633620466,coverage_credit=0,global_proof=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"root-delete-chains-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","dependencies","mutex","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
