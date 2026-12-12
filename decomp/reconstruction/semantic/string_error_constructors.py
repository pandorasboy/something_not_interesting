#!/usr/bin/env python3
"""Concrete String(char const*) and ErrorDetails constructors. Original small
COW representation construction, typed InternalContent allocation, copy,
atomic retain/release and SmartPtr adoption; null/empty or bounded terminated
source, exact immutable ErrorDetails literal. Synthetic heap/lock and string
imports only; no terminal disposal, allocation failure, concurrency or unwind."""
from custom_string_allocation import *
import custom_string_allocation as sa
STRING=0x14434dc
ERROR=0x1410734
LITERAL=0x187ae40
ROOTS={STRING:0,ERROR:1}
NEW_GRAPH={
 STRING:{32:0x14061b8,64:0x1511ebc,84:0x151225c,96:0x1511ebc,112:0x1511ecc,148:0x151cf48,164:0x1436a3c,180:cow.INTERNAL,192:0x151cf88,200:0x140b3fc},
 ERROR:{16:0x14061b8,52:STRING},
 0x151225c:{32:CSTR,40:0x14061b8},0x1511ecc:{24:0x155e6c8,32:0x14061b8},
 0x155e6c8:{36:0x15b5a68,52:0x155e860},
 0x15b5a68:{44:0x1511ebc,60:0x15b5bcc,104:0x1608024,108:0x15b5dfc},
 0x151cf48:{48:A},0x151cf88:{48:0x1406290,60:0x122962c},
 0x1406290:{20:0x1406124},0x140b3fc:{16:cow.DTOR},
}
NEW_DEAD={STRING:[232,252,272],0x15b5a68:[128,152,164,176,184,204]}
def derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old):
    cd,cr,crows,cs=cow.derive(data,rank,old,inspection,atomic)
    desc0,rows,raw,edges,slots,bindings,proof=sa.derive(data,rank,prior,extra,native,inspection,atomic,previous,old)
    assert not allocation["rejected"] and allocation["common"]==canon(proof) and {m["va"] for m in allocation["models"]}==set(desc0)
    for m in allocation["models"]:
        v=m["va"];assert m["descriptor"]==canon(desc0[v]) and m["body_sha256"]==digest(raw[v]) and m["native_cases"]==16
    image=Image(data);text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    for v,b in cr.items():
        if v in raw:assert raw[v]==b
        raw[v]=b
    for v,e in cs["edges"].items():
        edges[v]=e["branch"]
        rec=e["record"]
        if rec:
            at=rec["branch_va"];bindings[at]=rec
            value=rec["target_va"];assert value and (rec["slot_va"] not in slots or slots[rec["slot_va"]]==value)
            slots[rec["slot_va"]]=value
    for q in (cs["internal"],cs["ref"]):slots[q["got"]]=q["table"]
    rows={r["va"]:r for r in inspection["bodies"]};desc={};required=set()
    graph={**sa.GRAPH,**cow.GRAPH,**NEW_GRAPH}
    def visit(v,seen):
        if v in seen or v in CORE:return
        seen.add(v)
        for t in graph.get(v,{}).values():
            if isinstance(t,int):visit(t,seen)
    for v,k in ROOTS.items():
        seen=set();visit(v,seen);required|=seen
        n=native[v];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
        desc[v]=dict(kind=k,closure=sorted(seen),internal_point=cs["internal"]["point"],internal_got=cs["internal"]["got"],ref_got=cs["ref"]["got"])
    for v in sorted(required):
        if v in raw and v not in NEW_GRAPH:continue
        r=rows[v];n=native[v];size=r["size"]
        assert n["defined_symbol"]=="1" and n["name"]==r["name"] and {s for s,_ in symbols[v]}=={size}
        assert 4<=size<=1024 and size%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        assert sorted(a for _,a in symbols[v])==r["aliases"]
        b=image.file_bytes(v,size);assert digest(b)==r["body_sha256"] and r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        if v in raw:assert b==raw[v]
        raw[v]=b
        active=NEW_GRAPH.get(v,{})
        assert set(active)|set(NEW_DEAD.get(v,[]))=={e["offset"] for e in r["edges"]}
        for e in r["edges"]:
            off=e["offset"];w,=struct.unpack_from("<I",b,off)
            assert w&0xfc000000==0x94000000 and e["kind"]=="call" and v+off+4*lift.sign_value(w&0x3ffffff,26)==e["target"]
            if off not in active:continue
            t=active[off];rec=e["binding"];assert rec==stubs[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==t
            assert rec["symbol"] in [a for _,a in symbols[t]]
            at=rec["branch_va"];stub=image.file_bytes(at,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if at in raw:assert raw[at]==stub and bindings[at]==rec
            raw[at]=stub;bindings[at]=rec;edges[v+off]=at
            assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==t
            slots[rec["slot_va"]]=t
    aw,lw=struct.unpack_from("<II",raw[ERROR],40)
    assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000001
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((ERROR+40)&~4095)+(imm<<12)+((lw>>10)&4095)==LITERAL
    lit=image.immutable(LITERAL,4);assert lit==b"N/A\0" and list(lit)==inspection["error_details_literal"]["bytes"]
    return desc,rows,raw,edges,slots,bindings,dict(prior_allocation=proof,prior_cow=cs,new_graph=NEW_GRAPH,new_dead=NEW_DEAD,literal=inspection["error_details_literal"])

def fixture(va,d,seed,raw,edges,slots,bindings):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    length=3 if kind else (0,0,1,3,7,15,23,31)[mode]
    null=not kind and mode==0
    source=b"N/A\0" if kind else bytes(1+(seed*13+i*17)%255 for i in range(length))+bytes(1)+bytes([0xa3])*(32-length)
    source_at=bias+LITERAL if kind else SOURCE
    receiver=HANDLE+8*kind
    reentrant=mode in (4,6);sel=bias+0x25000000 if mode&1 else 0
    sent=bias+SENT
    heap=HEAP+(seed%4)*8
    rep=heap+24 if length else sent
    internal=heap+128+24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(40))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,0x40c00000,4);put(node,40,4000+seed)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),source_at:source,sent:bytes(32),bias+TERMINAL:bytes(1),bias+cow.GOT:sel.to_bytes(8,"little")}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];copies=[];lengths=[];allocations=[]
    def allocate(h,size):
        align=4;category=0x40c00000;total=size+28;ptr=h+24
        assert h%4==0 and 0<size<=64 and HEAP<=h<ptr+size<=HEAP+256
        allocations.append((h,size));events.extend([(1,bias+MUTEX,0,0,0),(2,total,0,0,h),(3,h,0,24,h),(5,bias+MUTEX,0,0,0)])
        for off,val,n in ((0,h,8),(8,total,4),(12,4,4),(16,category,4),(20,0,4)):put(expected[HEAP],h-HEAP+off,val,n)
        wr.update(span(h,24));rd.update(span(bias+G,32));wr.update(span(bias+G,24))
        for off,inc in ((0,1),(8,1),(16,size)):put(expected[bias+G],off,get(expected[bias+G],off)+inc)
        rd.update(span(h+8,4)|span(COUNTER+36,1))
        if reentrant:
            rd.update(span(COUNTER+32,4));wr.update(span(COUNTER+32,4));put(expected[COUNTER],32,get(expected[COUNTER],32,4)+size+4,4)
        else:
            rd.update(span(h+12,8)|span(COUNTER+56,8)|span(NODE+16,8)|span(NODE+32,4)|span(NODE+40,8))
            wr.update(span(COUNTER+36,1)|span(NODE+40,8));put(expected[NODE],40,get(expected[NODE],40)+size)
    if not null:lengths.append((source_at,length))
    if length:
        allocate(heap,length+25)
        put(expected[HEAP],rep-HEAP,length);put(expected[HEAP],rep-HEAP+8,length);put(expected[HEAP],rep-HEAP+16,0,4)
        expected[HEAP][rep-HEAP+24:rep-HEAP+24+length+1]=source[:length+1]
        wr|=span(rep,8)|span(rep+8,12)|span(rep+24,length+1);rd|=span(bias+TERMINAL,1)|span(bias+cow.GOT,8)
        if length==1:rd|=span(source_at,1)
        else:copies.append((rep+24,source_at,length))
    rd|=span(rep+16,4)
    allocate(heap+128,24)
    put(expected[HEAP],internal-HEAP,bias+d["internal_point"]);put(expected[HEAP],internal-HEAP+8,1,4);put(expected[HEAP],internal-HEAP+16,rep+24)
    rd|=span(internal+8,4)|span(receiver,8);wr|=span(internal,12)|span(internal+16,8)|span(receiver,8)
    put(expected[HANDLE],8*kind,internal)
    if kind:
        put(expected[HANDLE],0,0x7fffffff,4);put(expected[HANDLE],16,0);put(expected[HANDLE],24,0xffffffff,4)
        wr|=span(HANDLE,4)|span(HANDLE+16,8)|span(HANDLE+24,4)
    args=[HANDLE] if kind else [HANDLE,0 if null else source_at]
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
            i=sum(e[0]==2 for e in actual_events)
            if i>=len(allocations) or [uc.reg_read(regs[j])&0xffffffff for j in range(4)]!=[allocations[i][1],4,0,0x40c00000]:return fail(("alloc_forward",seed,i))
        if pc==cow.RETAIN and uc.reg_read(regs[0])!=rep:return fail(("retain_rep",seed))
        if pc==cow.DISPOSE:
            if uc.reg_read(regs[0])!=rep:return fail(("dispose_rep",seed))
            if length and get(bytes(uc.mem_read(rep+16,4)),0,4)!=1:return fail(("not_nonterminal_temporary",seed))
        if pc==0x1406290 and uc.reg_read(regs[0])!=internal:return fail(("inc_receiver",seed))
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
        if id==4:return fail(("unexpected_terminal_release",site))
        actual_events.append((id,x,y,z,r));uc.reg_write(regs[0],r)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,insn)
    u.emu_start(bias+va,STOP,count=8192)
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events
    assert actual_events==events and copy_events==copies and length_events==lengths
    assert trace.count(CREATE)==int(bool(length)) and trace.count(A)==len(allocations) and trace.count(F)==0
    assert trace.count(cow.INTERNAL)==trace.count(cow.RETAIN)==trace.count(cow.DISPOSE)==1
    assert trace.count(cow.ADD)==trace.count(cow.EXCHANGE)==int(bool(length))
    assert trace.count(0x14066d8)==trace.count(0x14066a8)==int(bool(length) and bool(sel))
    assert trace.count(0x1406740)==trace.count(0x1406704)==int(bool(length) and not sel)
    assert trace.count(0x1406290)==trace.count(0x1406124)==trace.count(0x122962c)==1
    assert trace.count(STRING)==1 and trace.count(ERROR)==kind
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc==cow.INTERNAL+36:expected_slots|=span(bias+d["internal_got"],8)
        if pc==cow.REF+28:expected_slots|=span(bias+d["ref_got"],8)
        if pc in (0x15b5b4c,):expected_slots|=span(bias+SENT_SLOT,8)
        if pc==0x155ea08:expected_slots|=span(bias+TERMINAL_SLOT,8)
        if pc in (0x1401118,0x1401128,0x14011a0,0x14011b0):expected_slots|=span(bias+0x1df9270,8)
        if pc in (0x1401134,0x1401144):expected_slots|=span(bias+0x1dfc260,8)
        if pc in (0x1401154,0x1401164):expected_slots|=span(bias+0x1dfd400,8)
        if pc in (0x1401b04,0x1401cc0):expected_slots|=span(bias+0x1dff458,8)
    assert slot_reads==expected_slots
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in expected.items())
    vals=[va,seed,kind,bias,length,int(null),heap,int(reentrant),int(bool(sel)),d["internal_point"]+bias,source_at,*[x for b in regions.values() for x in b]]
    out=[*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e],len(copies),*[x for e in copies for x in e],len(lengths),*[x for e in lengths for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,copy_events=copy_events,length_events=length_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA)
    prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA)
    extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    dep=load_json(a.dependencies/"string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    atomic=load_json(a.atomic/"string-cow-atomic-inspection.json",cow.ATOMIC_SHA)
    prev=load_json(a.previous/"custom-cow-string-families-evidence.json","53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c")
    alloc=load_json(a.allocation/"custom-string-allocation-evidence.json","4ae246b7a2b5fde47c57c5ba4e7b746763d3ce08855e8e7cca8add974e6120dc")
    desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,alloc,cow.current(a.old))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"string-error-constructors-fixtures.txt").open("w") as f:
        f.write("gt403-string-error-constructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="StringErrorConstructorsModel::"+("ConstructString","ConstructErrorDetails")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16634629881,inspection_artifact=INSPECTION,dependency_artifact=16633439468,atomic_artifact=16633852276,previous_artifact=16634008475,allocation_artifact=16635646208,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"string-error-constructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","inspection","closure","fde","dependencies","atomic","previous","allocation","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
