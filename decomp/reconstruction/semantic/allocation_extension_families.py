#!/usr/bin/env python3
"""Remaining exact ContainerAllocator shapes, with restricted affine arithmetic
proof and original allocator/trait replay. Unsupported shapes stay rejected."""
from allocation_growth_families import *
import allocation_growth_families as ag
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

def affine(b,va):
    """Prove count multiplication in a deliberately small straight-line subset."""
    regs={"x0":(1,0),"x1":(1,0),"xzr":(0,0)}
    def val(s):
        if s.startswith("#"):return (0,int(s[1:],0)&MASK)
        if s not in regs:raise ValueError("uninitialized_register:"+s)
        return regs[s]
    def plus(a,b,sgn=1):return tuple((x+sgn*y)&MASK for x,y in zip(a,b))
    def scale(a,n):return tuple(x*n&MASK for x in a)
    def mul(a,b):
        if a[0] and b[0]:raise ValueError("nonlinear")
        return scale(a,b[1]) if not b[0] else scale(b,a[1])
    ins=list(Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,va))
    if len(ins)*4!=len(b):raise ValueError("undecoded_arithmetic")
    for i in ins:
        op=i.mnemonic;p=i.op_str.split(", ");d=p[0]
        if d not in ("x0","x1","x2","x3","x4","x5","x6","x7","x8","x9"):raise ValueError("arithmetic_destination:"+d)
        if op=="mov" and len(p)==2:v=val(p[1])
        elif op=="lsl" and len(p)==3:v=scale(val(p[1]),1<<int(p[2][1:],0))
        elif op in ("add","sub") and len(p) in (3,4):
            q=val(p[2])
            if len(p)==4:
                if not p[3].startswith("lsl #"):raise ValueError("unsupported_shift")
                q=scale(q,1<<int(p[3][5:],0))
            v=plus(val(p[1]),q,1 if op=="add" else -1)
        elif op=="mul" and len(p)==3:v=mul(val(p[1]),val(p[2]))
        elif op=="madd" and len(p)==4:v=plus(mul(val(p[1]),val(p[2])),val(p[3]))
        elif op=="movk" and len(p) in (2,3):
            a,c=val(d)
            if a:raise ValueError("movk_nonconstant")
            sh=int(p[2][5:],0) if len(p)==3 and p[2].startswith("lsl #") else 0
            v=(0,(c&~(0xffff<<sh))|(int(p[1][1:],0)<<sh))
        else:raise ValueError("unsupported_arithmetic:"+op+" "+i.op_str)
        regs[d]=v
    stride,offset=val("x1")
    if offset or not 1<=stride<=4096:raise ValueError("unsupported_stride:"+str((stride,offset)))
    return stride,[{"offset":i.address-va,"mnemonic":i.mnemonic,"operands":i.op_str} for i in ins]

def derive(data,rank,prior,extra,native):
    image,first,firstrows,raw,edges,slots,bindings,proof,_=ag.derive(data,rank,prior,extra,native)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    desc={};rows={};excluded=[]
    def exact(va):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=sizes.pop();assert 0<size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        return image.file_bytes(va,size)
    def bind(va,b,off,rec):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        at=rec["branch_va"];assert stubs[at]==rec and rec["kind"]=="defined_plt"
        raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];edges[va+off]=at
    def norm(b,off):
        ws=list(struct.unpack("<"+"I"*(len(b)//4),b));ws[off//4]&=0xfc000000
        return digest(struct.pack("<"+"I"*len(ws),*ws))
    sample=raw[next(v for v,d in first.items() if not d["vector"])]
    def suffix(b):
        ws=list(struct.unpack("<11I",b[-44:]));ws[0]&=0x9f00001f;ws[1]&=0xffc003ff;ws[7]&=0xfc000000
        return ws
    candidates=[v for v,n in native.items() if v not in first and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"].startswith("ubiservices::ContainerAllocator<") and ">::allocate(" in n["name"]]
    assert len(candidates)==116
    for va in sorted(candidates):
        n=native[va];b=exact(va);size=len(b)
        try:
            if size<68 or b[:24]!=sample[:24] or suffix(b)!=suffix(sample):raise ValueError("different_prologue_or_suffix")
            stride,arith=affine(b[24:-44],va+24)
            aw,lw=struct.unpack_from("<II",b,size-44)
            assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000004
            addr=((va+size-44)&~4095)+(lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)<<12)+((lw>>10)&4095)
            if not image.segment(addr,1):raise ValueError("source_address")
            off=size-16;w,=struct.unpack_from("<I",b,off)
            target=va+off+4*lift.sign_value(w&0x3ffffff,26);rec=stubs.get(target)
            if not rec or rec["kind"]!="defined_plt" or rec["target_va"]!=WRAPPER:raise ValueError("different_allocator_target")
        except ValueError as e:
            excluded.append(dict(va=va,name=n["name"],body_sha256=digest(b),reason=str(e)));continue
        bind(va,b,off,rec);raw[va]=b;rows[va]=dict(name=n["name"],body_sha256=digest(b),aliases=sorted(a for _,a in symbols[va]))
        desc[va]=dict(kind=0,stride=stride,vector=False,source_address=addr,additional_bodies=[WRAPPER],binding=rec,arithmetic=arith,aliases=rows[va]["aliases"])
    containers=set(desc)
    groups={g["skeleton_sha256"]:g for g in rank["groups"]};deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    shape=next(d["trait_skeleton"] for d in first.values() if d["vector"])
    for r in groups[VECTOR]["members"]:
        va=r["va"]
        if va in first:continue
        n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        b=exact(va);assert len(b)==60 and digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"]
        e,=r["edges"];assert e["offset"]==36;rec=e["binding"];trait=deps[rec["target_va"]];tb=exact(trait["va"])
        assert len(tb)==44 and digest(tb)==trait["body_sha256"] and sorted(a for _,a in symbols[trait["va"]])==trait["aliases"]
        t,=trait["edges"];assert t["offset"]==28;child=t["binding"];cv=child["target_va"]
        if cv not in containers:
            excluded.append(dict(va=va,name=r["name"],target=cv,body_sha256=digest(b),reason="unproven_container_target"));continue
        assert native[trait["va"]]["semantic_model"] and norm(b,36)==VECTOR and norm(tb,28)==shape
        bind(va,b,36,rec);bind(trait["va"],tb,28,child)
        cd=desc[cv];raw[va]=b;raw[trait["va"]]=tb;rows[va]=r
        desc[va]=dict(kind=0,stride=cd["stride"],vector=True,source_address=cd["source_address"],additional_bodies=[trait["va"],cv,WRAPPER],trait_va=trait["va"],container_va=cv,trait=rec,child=child,trait_sha256=digest(tb),trait_skeleton=shape,root_skeleton=VECTOR)
    assert len(desc)+len(excluded)==189 and not set(desc)&set(first)
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=0;mode=seed//2;alloc=True
    stride=d["stride"];vector=d["vector"]
    count=(0,1<<32,1,1,max(1,min(2,256//stride)),(1<<32)+1,1,max(1,min(4,256//stride)))[mode]
    wide=(count*stride)&MASK;size=wide&0xffffffff
    align=4;category=0x40c00000;typ=0;total=24+align+size
    success=mode>=3;active=size!=0;reentrant=mode in (4,6)
    assert size<=4096 and active==(mode>=2)
    payload_len=max(256,size+64)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(payload_len));handle=bytearray((seed+i*19)&255 for i in range(16))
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
    if kind==4:rd|=span(HANDLE,8);wr|=span(HANDLE,8);put(expected[HANDLE],0,0)
    args=[HANDLE,count,0x12345678]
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
    for p in sorted(CORE|{va}|set(bindings)|set(d.get("additional_bodies",[]))):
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
        if vector and pc==d["trait_va"]:
            if [uc.reg_read(regs[i]) for i in range(2)]!=args[:2]:return fail(("trait_forward",hex(pc),seed))
        if vector and pc==d["container_va"]:
            if [uc.reg_read(regs[i]) for i in range(3)]!=[HANDLE,count,0]:return fail(("container_forward",hex(pc),seed))
        if pc==WRAPPER:
            if [uc.reg_read(regs[i]) for i in range(6)]!=[wide,align,1,category,bias+d["source_address"],0x33]:return fail(("wrapper_forward",hex(pc),seed))
        if pc==A and kind==0:
            if [uc.reg_read(regs[i])&0xffffffff for i in range(4)]!=[size,align,0,category]:return fail(("alloc_forward",seed))
        if pc==REF and kind==1:
            if not (uc.reg_read(regs[1])==4 and uc.reg_read(regs[2])==bias+d["source_address"] and uc.reg_read(regs[3])==0x3a and get(bytes(uc.mem_read(uc.reg_read(regs[0]),8)),0)==inputptr):return fail(("free_forward",seed))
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
    enters=int(not vector or count!=0)
    assert trace.count(WRAPPER)==trace.count(A)==enters
    if vector:
        assert trace.count(d["trait_va"])==trace.count(d["container_va"])==enters
    assert trace.count(REF)==trace.count(F)==0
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
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),count,stride,int(vector),payload_len,*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,count=count,stride=stride,vector=vector,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)
    extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    summary=af.load_json(a.catalog/"catalog-summary.json",SUMMARY_SHA)
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==25463
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"allocation-extension-families-fixtures.txt").open("w") as f:
        f.write("gt403-allocation-extension-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va]
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=len(raw[va]),body_sha256=digest(raw[va]),
                model="AllocationExtensionFamiliesModel::"+("VectorAllocate" if d["vector"] else "ContainerAllocate"),
                descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,
        global_proof=proof,structural_rejections=excluded,models=models,rejected=rejected,
        native_cases=len(models)*CASES,
        domain="proven affine count/stride shapes; zero count vs nonzero truncated zero; bounded size <=4096; failed/successful synthetic malloc; existing singleton or reentrant accounting; no actual heap, contention, insertion, erase, unwind or arbitrary allocator ABI")
    (a.out/"allocation-extension-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(excluded)==189 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
