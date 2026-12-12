#!/usr/bin/env python3
"""Small custom COW representation creation/destruction and string construction.
Exact original allocator accounting, small successful allocations, empty sentinel,
nonoverlapping bounded copies and length/terminator writes. Synthetic successful
heap/lock, strlen and memcpy contracts. No page rounding, failure, leaked clone,
arbitrary allocator state, actual concurrency or unwind."""
from allocator_families import *
import allocator_families as af
import string_surface_dependency_inspection as si
import custom_cow_string_families as cow
import refcounted_base_destructors as rb
CREATE=0x15b5c64
DESTROY=0x15b5b60
SETLEN=0x155e99c
RANGE=0x1611530
AUX=0x15c0814
CSTR=0x151e270
DEALLOC=0x1608084
SOURCE=0xd00100
ALLOCATOR=0xe00100
SENT=cow.SENT
SENT_SLOT=cow.SENT_SLOT
TERMINAL=25818432
TERMINAL_SLOT=31459104
ROOTS={CREATE:0,DESTROY:1,SETLEN:2,RANGE:3,AUX:4,CSTR:5}
GRAPH={
 CREATE:{264:0x155e7dc,280:0x16080bc,296:0x1226700,320:0x15b5e14},
 DESTROY:{44:0x155e7dc,60:DEALLOC},
 SETLEN:{16:0x15b5b44,68:0x15b5e14,88:0x15b5dfc,116:0x14063b8},
 RANGE:{52:0x1511ebc,68:0x15b5bcc,112:0x1608024,116:0x15b5dfc,128:0x1642e8c,200:0x160cda0,220:CREATE,232:0x15b5dfc,244:0x1642eac,256:SETLEN,264:0x15b5dfc},
 AUX:{40:RANGE},CSTR:{44:0x140640c,80:0x156b5e8,96:0x155e860},
 0x16080bc:{52:0x151b1e8},DEALLOC:{44:REF},0x151b1e8:{48:A},
 0x1608024:{8:0x15b5b44},0x160cda0:{28:0x16402ec,44:0x1640300},
 0x1642eac:{44:0x15b5db4},0x15b5db4:{40:0x14063b8,60:0x1406494},
 0x1406494:{44:"memcpy"},0x140640c:{16:"strlen"},0x156b5e8:{32:AUX},0x155e860:{28:0x155e7dc},
}
DEAD={CREATE:[48],DESTROY:[88,96],RANGE:[188,280,288,292,304,308]}
def canon(v):return json.loads(json.dumps(v))
def load168(path):
    s=load_json(path/"catalog-summary.json","7472e4f5d4226af87f17d501ebfb8b30b305d824f5e3d4518ee6dd965c280757")
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==27678
    p=path/"native-functions.tsv";assert digest(p.read_bytes())=="7f48ec673dddb233d4280624a119d63d067ae8f973431fd92906c8f997bde028"
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,prior,extra,native,inspection,atomic,previous,old):
    assert digest(data)==lift.SHA
    cd,cr,_,cs=cow.derive(data,rank,old,inspection,atomic)
    assert previous["common"]==canon(cs) and not previous["rejected"] and {m["va"] for m in previous["models"]}==set(cd)
    for m in previous["models"]:
        v=m["va"];assert m["descriptor"]==canon(cd[v]) and m["body_sha256"]==digest(cr[v]) and m["native_cases"]==16
    image,base,oldrows,raw,edges,slots,bindings,proof=af.derive(data,rank,prior,extra)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    rows={r["va"]:r for r in inspection["bodies"]};desc={};required=set()
    def visit(v,seen):
        if v in seen or v in CORE:return
        seen.add(v)
        for t in GRAPH.get(v,{}).values():
            if isinstance(t,int):visit(t,seen)
    for v,k in ROOTS.items():
        seen=set();visit(v,seen);required|=seen
        n=native[v];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
        desc[v]=dict(kind=k,closure=sorted(seen))
    for v in sorted(required):
        r=rows[v];n=native[v];size=r["size"]
        assert n["defined_symbol"]=="1" and n["name"]==r["name"] and {s for s,_ in symbols[v]}=={size}
        assert 4<=size<=1024 and size%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        assert sorted(a for _,a in symbols[v])==r["aliases"]
        b=image.file_bytes(v,size);assert digest(b)==r["body_sha256"] and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        if v in raw:assert b==raw[v]
        raw[v]=b
        active=GRAPH.get(v,{})
        assert set(active)|set(DEAD.get(v,[]))=={e["offset"] for e in r["edges"]}
        for e in r["edges"]:
            off=e["offset"];w,=struct.unpack_from("<I",b,off)
            assert w&0xfc000000==0x94000000 and e["kind"]=="call" and v+off+4*lift.sign_value(w&0x3ffffff,26)==e["target"]
            if off not in active:continue
            t=active[off];rec=e["binding"];assert rec==stubs[e["target"]]
            if isinstance(t,str):assert rec["kind"]=="import_plt" and rec["symbol"]==t and rec["target_va"]==0
            else:assert rec["kind"]=="defined_plt" and rec["target_va"]==t and rec["symbol"] in [a for _,a in symbols[t]]
            at=rec["branch_va"];stub=image.file_bytes(at,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if at in raw:assert raw[at]==stub and bindings[at]==rec
            raw[at]=stub;bindings[at]=rec;edges[v+off]=at
            value=rec["target_va"] or 0x23000000+at
            assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==value
            slots[rec["slot_va"]]=value
    for v,ao,slot,target in ((0x15b5b44,4,SENT_SLOT,SENT),(SETLEN,104,TERMINAL_SLOT,TERMINAL)):
        aw,lw=struct.unpack_from("<II",raw[v],ao)
        assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and (lw>>5)&31==aw&31
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        assert ((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)==slot
        rel=relocation(image,slot);assert rel and rel.kind==1025 and rel.addend==0
        sym=image.symbols[rel.symbol];assert sym["section"]!=0 and sym["va"]==target
        assert sym["name"].endswith("20_S_empty_rep_storageE" if target==SENT else "11_S_terminalE")
        slots[slot]=target
    assert image.immutable(TERMINAL,1)==bytes(1)
    # All core/batch PLT bindings are retained exactly, but unexecuted call
    # sites and other family bodies are not allowed by the trace checks.
    return desc,rows,raw,edges,slots,bindings,dict(allocator_proof=proof,prior_cow=previous["common"],active_graph=GRAPH,dead_edges=DEAD,terminal_va=TERMINAL,terminal_slot=TERMINAL_SLOT)

def fixture(va,d,seed,raw,edges,slots,bindings):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    length=(0,1,3,7,8,15,23,31)[mode]
    old=(0,0,2,4,0,8,12,16)[mode] if kind==0 else 0
    capacity=length
    if kind==0 and old<capacity<2*old:capacity=2*old
    if kind in (1,2):capacity=max(1,length)+4
    size=capacity+25;align=4;category=0x40c00000;typ=0;total=size+28
    assert size<=64
    alloc=kind in (0,3,4,5);active=kind in (0,1) or (kind in (3,4,5) and length>0)
    success=alloc and active;reentrant=mode in (4,6)
    empty=kind==2 and mode<2
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    sent=bias+SENT;rep=sent if empty else ptr
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(16))
    source=bytes(1+(seed*13+i*17)%255 for i in range(length))+bytes(1)+bytes([0xa3])*(32-length)
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if kind==1:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
        put(payload,ptr-HEAP+8,capacity)
    if kind==2 and not empty:put(payload,ptr-HEAP+8,capacity)
    put(handle,0,ptr if kind==1 else 0)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),SOURCE:source,sent:bytes(32),bias+TERMINAL:bytes(1)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];copies=[];lengths=[]
    def event(id,x,y=0,z=0,r=0):events.append((id,x,y,z,r))
    if active:
        event(1,bias+MUTEX)
        if alloc:
            event(2,total,r=heap)
            event(3,header,0,24,header)
            for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(expected[HEAP],header-HEAP+off,val,n)
            wr|=span(header,24);rd|=span(bias+G,32);wr|=span(bias+G,24)
            for off,inc in ((0,1),(8,1),(16,size)):put(expected[bias+G],off,get(g,off)+inc)
        else:
            rd|=span(header,8)|span(bias+G,8)|span(bias+G+24,8);wr|=span(bias+G,8)
            put(expected[bias+G],0,get(g,0)-1)
        rd|=span(header+8,4)|span(COUNTER+36,1)
        if reentrant:
            rd|=span(COUNTER+32,4);wr|=span(COUNTER+32,4);put(expected[COUNTER],32,get(counter,32,4)+(total-24)*(1 if alloc else -1),4)
        else:
            rd|=span(header+12,8)|span(COUNTER+56,8)|span(NODE+16,8)|span(NODE+32,4)|span(NODE+40,8)
            wr|=span(COUNTER+36,1)|span(NODE+40,8);put(expected[NODE],40,get(node,40)+size*(1 if alloc else -1))
        if not alloc:event(4,heap)
        event(5,bias+MUTEX)
    if kind==1:rd|=span(ptr+8,8)
    if success:
        put(expected[HEAP],ptr-HEAP+8,capacity);put(expected[HEAP],ptr-HEAP+16,0,4)
        wr|=span(ptr+8,12)
    if kind==2 and not empty or kind>=3 and length:
        put(expected[HEAP],ptr-HEAP,length);put(expected[HEAP],ptr-HEAP+16,0,4)
        expected[HEAP][ptr-HEAP+24+length]=0
        wr|=span(ptr,8)|span(ptr+16,4)|span(ptr+24+length,1);rd|=span(bias+TERMINAL,1)
    if kind>=3 and length:
        expected[HEAP][ptr-HEAP+24:ptr-HEAP+24+length]=source[:length];wr|=span(ptr+24,length)
        if length==1:rd|=span(SOURCE,1)
        else:copies.append((ptr+24,SOURCE,length))
    result=ptr if kind==0 else (sent+24 if not length else ptr+24) if kind in (3,4) else 0
    if kind==5:
        put(expected[HANDLE],0,sent+24 if not length else ptr+24);wr|=span(HANDLE,8);lengths.append((SOURCE,length))
    args=([length,old,ALLOCATOR] if kind==0 else [ptr,ALLOCATOR] if kind==1 else [rep,length] if kind==2 else [SOURCE,SOURCE+length,ALLOCATOR,0] if kind in (3,4) else [HANDLE,SOURCE,ALLOCATOR])
    # Allocation tag values are forwarded by exact original wrappers; the
    # allocator strips the operation type before its original core.
    # Isolated original instruction execution; only permitted roots/core/PLT
    # are executable. No raw image mapping or external allocator execution.
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owner={};ep={};slot_bytes=set();stack_writes=set();reads=set();writes=set();slot_reads=set();trace=[];actual_events=[];copy_events=[];length_events=[];bad=[];freed=set();links=[STOP];last=[None]
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    for p,b in regions.items():mem(p,b)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    # Only current root + common dependency code, not other family members.
    for p in sorted(CORE|set(d["closure"])|set(bindings)):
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
        if pc==A:
            if [uc.reg_read(regs[i])&0xffffffff for i in range(4)]!=[size,align,0,category]:return fail(("alloc_forward",seed))
        if pc==F and uc.reg_read(regs[0])!=ptr:return fail(("free_forward",seed))
        if pc==CREATE and kind>=3:
            if uc.reg_read(regs[0])!=length or uc.reg_read(regs[1])!=0:return fail(("construct_capacity",seed))
        if pc==DEALLOC:
            if uc.reg_read(regs[1])!=ptr or uc.reg_read(regs[2])!=size:return fail(("deallocate_size",seed))
        if pc not in ep:return
        rec=ep[pc];lr=uc.reg_read(regs[30]);site=lr-bias-4
        if rec["symbol"] in ("strlen","memcpy"):
            if trace[-5:-1]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at or edges.get(site)!=rec["branch_va"]:return fail(("string_import_identity",site))
            if rec["symbol"]=="strlen":
                if site!=0x140641c or len(length_events)>=len(lengths):return fail(("strlen_site",site))
                p,n=lengths[len(length_events)]
                if uc.reg_read(regs[0])!=p or bytes(uc.mem_read(p,n+1))!=source[:n+1] or 0 in source[:n] or source[n]!=0:return fail(("strlen_argument",p,n))
                length_events.append((p,n));uc.reg_write(regs[0],n)
            else:
                if site!=0x14064c0 or len(copy_events)>=len(copies):return fail(("memcpy_site",site))
                x,y,n=copies[len(copy_events)]
                if [uc.reg_read(regs[i]) for i in range(3)]!=[x,y,n] or not span(x,n)<=wr or span(x,n)&span(y,n):return fail(("memcpy_argument",x,y,n))
                blob=bytes(uc.mem_read(y,n));assert blob==source[:n]
                uc.mem_write(x,blob);writes.update(span(x,n));copy_events.append((x,y,n));uc.reg_write(regs[0],x)
            return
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
    assert actual_events==events and copy_events==copies and length_events==lengths
    assert trace.count(CREATE)==int(success) and trace.count(DESTROY)==int(kind==1)
    assert trace.count(A)==int(success) and trace.count(F)==int(kind==1)
    assert trace.count(SETLEN)==int(kind==2 or kind>=3 and length>0)
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc in (0x15b5b4c,):expected_slots|=span(bias+SENT_SLOT,8)
        if pc==0x155ea08:expected_slots|=span(bias+TERMINAL_SLOT,8)
        if pc in (0x1401118,0x1401128,0x14011a0,0x14011b0):expected_slots|=span(bias+0x1df9270,8)
        if pc in (0x1401134,0x1401144):expected_slots|=span(bias+0x1dfc260,8)
        if pc in (0x1401154,0x1401164):expected_slots|=span(bias+0x1dfd400,8)
        if pc in (0x1401b04,0x1401cc0):expected_slots|=span(bias+0x1dff458,8)
    assert slot_reads==expected_slots
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in expected.items())
    if kind in (0,3,4):assert u.reg_read(regs[0])==result
    vals=[va,seed,kind,bias,length,old,capacity,heap,int(reentrant),*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e],len(copies),*[x for e in copies for x in e],len(lengths),*[x for e in lengths for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,copy_events=copy_events,length_events=length_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA)
    prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA)
    extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    dep=load_json(a.dependencies/"string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    atomic=load_json(a.atomic/"string-cow-atomic-inspection.json",cow.ATOMIC_SHA)
    prev=load_json(a.previous/"custom-cow-string-families-evidence.json","53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c")
    desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,cow.current(a.old))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"custom-string-allocation-fixtures.txt").open("w") as f:
        f.write("gt403-custom-string-allocation-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="CustomStringAllocationModel::"+("Create","Destroy","SetLength","ConstructRange","ConstructRangeAux","ConstructCString")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16634629881,inspection_artifact=INSPECTION,dependency_artifact=16633439468,atomic_artifact=16633852276,previous_artifact=16634008475,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"custom-string-allocation-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==6 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","inspection","closure","fde","dependencies","atomic","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
