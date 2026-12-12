#!/usr/bin/env python3
"""Typed JobAsyncWait construction with exact original JobAsync base,
both Job::Step paths, null wait step and allocating AsyncResultBase member.
Concrete RTTI/PLT bindings; successful synthetic bounded allocator, pthread
and string boundaries. No arbitrary PMF invocation, unwind or concurrency."""
from async_private_construction import *
import async_private_construction as ap
import job_async_constructors as jc
import re
GROUP="89c571ce8d0b0f5c913ef6d97670177bfbe50a469298ccc5dfbd03b6c23e809d"
CONTROLS=(0xd10100,0xd20100)
JOB_SOURCE=0xd30100
JOB_STEP=0xd40100
def derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,jobdep,mutex,old165,leaf,calls,private,jobhelpers,copy,job):
    pd,_,raw,edges,slots,bindings,proof=ap.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,jobdep,mutex,old165,leaf,calls)
    assert private["common"]==canon(proof) and not private["rejected"] and {m["va"] for m in private["models"]}==set(pd)
    for m in private["models"]:
        v=m["va"];assert m["descriptor"]==canon(pd[v]) and m["body_sha256"]==digest(raw[v]) and m["native_cases"]==16
    jd,jraw,jrows,js,excluded=jc.derive(data,rank,old165,jobhelpers,copy,leaf)
    assert job["common"]==canon(js) and not job["rejected"] and not excluded and {m["va"] for m in job["models"]}==set(jd)
    for m in job["models"]:
        v=m["va"];assert m["descriptor"]==canon(jd[v]) and m["body_sha256"]==digest(jraw[v]) and m["native_cases"]==16
        assert native[v]["semantic_model"]=="JobAsyncConstructorsModel::Construct"
    image,text,symbols=cs.sd.setup(data);p=rb.Proof(image,text,symbols,rank,native);types=unique_defined(image,"_ZTI")
    for v,b in jraw.items():
        if v in raw:assert raw[v]==b
        raw[v]=b
    g=p.groups[GROUP];assert len(g["members"])==67
    models={};rows={};rejected=[]
    for r in g["members"]:
        v=r["va"];p.new(r);b=p.exact(r);raw[v]=b;assert len(b)==152 and rb.normalized(b,52,56,[44,96,112,128,136])==GROUP
        es={e["offset"]:e["binding"] for e in r["edges"]};assert set(es)=={44,96,112,128,136}
        for off in es:assert p.binding(r,b,off)==es[off]
        assert es[96]["target_va"]==jc.STEP_INIT and es[112]["target_va"]==BASE and es[136]["symbol"]=="_Unwind_Resume"
        assert es[44]["target_va"] in jd
        jv=es[44]["target_va"];j=jd[jv]
        aliases=r["aliases"];assert len(aliases)==2 and all(re.search(r"C[12]ERK",a) for a in aliases) and len({re.sub(r"C[12]E","C_E",a) for a in aliases})==1
        owner=r["name"].split("::JobAsyncWait(",1)[0];assert j["point"]["owner"]==owner.replace("JobAsyncWait<","JobAsync<",1)
        # The typed base destructor is an explicitly excluded unwind-only
        # edge. The void* specialization is still unmodeled; prove its exact
        # defined symbol and matching owner, but do not execute or credit it.
        dv=es[128]["target_va"];dn=native[dv]
        assert es[128]["symbol"].endswith("D2Ev") and es[128]["symbol"] in [a for _,a in symbols[dv]]
        assert dn["defined_symbol"]=="1" and dn["name"]==j["point"]["owner"]+"::~JobAsync()"
        if not dn["semantic_model"]:
            assert (v,dv)==(0x151efbc,0x144d33c) and not dn["machine_lift"]
        w,l=struct.unpack_from("<II",b,52);assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);got=((v+52)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=exact_pointer(image,got,p.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=p.vt[sym];at=tab["va"];assert ed.virt.demangle([sym])[sym]=="vtable for "+owner and tab["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and struct.unpack_from("<II",b,60)==(0x91004021,0xf9000001)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        path=p.path(rt,j["point"]["rtti"]);assert path
        vp=dict(owner=owner,got=got,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,store_offset=64)
        member=j["member_descriptor"];cm=js["copy_common"]
        pts=[(jc.JOB,js["job_point"]),(jc.REF,js["ref_point"]),(jv,j["point"]),(jc.ac.BASE,cm["base_point"]),(member["inner"],member["inner_point"]),(j["member"],member["outer_point"]),(v,vp)]
        jslots={q["got"]:q["table"] for _,q in pts}
        jbindings={};closure={v,jv}
        def stub(rec):
            at=rec["branch_va"];t=rec["target_va"];assert rec==mc.STUBS[at] and rec["kind"]=="defined_plt" and t in raw
            st=image.file_bytes(at,16);assert st==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if at in raw:assert raw[at]==st
            raw[at]=st;jbindings[at]=rec;closure.add(t)
        def smart(rec):
            for k in ("copy","exchange","compare_exchange"):stub(rec[k])
        for o in (44,96,112):stub(es[o])
        for rec in (j["get"],js["desc_get"],js["get_deref"],j["job"],js["ref_root"],js["wait_state"],js["step_copy"],j["member_binding"],member["outer_call"],member["inner_base"],cm["base_call"],member["inner_member"]):stub(rec)
        for o in (36,104,136,160,196,208,224,236):stub(js["job_calls"][o])
        smart(cm["base_smart"]);smart(member["member_smart"])
        je={}
        # Check exact external BL destinations against the typed dependency
        # records. Only the proven normal-return edges are activated.
        for own in closure:
            for i,(word,) in enumerate(struct.iter_unpack("<I",raw[own])):
                if word&0xfc000000==0x94000000:
                    site=own+4*i;target=site+4*lift.sign_value(word&0x3ffffff,26)
                    if target in jbindings:je[site]=target
        assert je[v+44]==es[44]["branch_va"] and je[v+96]==es[96]["branch_va"] and je[v+112]==es[112]["branch_va"]
        d=dict(pd[BASE]);d.update(closure=sorted(set(d["closure"])|closure),vptr_loads=d["vptr_loads"]+[(o+q["store_offset"]-8,q["got"]) for o,q in pts],job_root=jv,wait_point=vp["point"],member_point=member["outer_point"]["point"],default_desc=js["default_desc"],job_edges=sorted(je.items()),job_bindings=list(jbindings.values()),job_slots=sorted(jslots.items()),vtable=vp,rtti_path=path,root_bindings=es,base_descriptor=j)
        models[v]=d;rows[v]=r
    assert len(models)==67
    return models,rows,raw,edges,slots,bindings,dict(private_common=proof,job_common=js,private_artifact=16635838826,job_artifact=16627732884),rejected

def fixture(va,d,seed,raw,edges,slots,bindings):
    kind=1;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    edges=dict(edges);slots=dict(slots);bindings=dict(bindings)
    for site,branch in d["job_edges"]:
        assert site not in edges or edges[site]==branch;edges[site]=branch
    for rec in d["job_bindings"]:
        at=rec["branch_va"];assert at not in bindings or bindings[at]==rec;bindings[at]=rec
        slot=rec["slot_va"];target=rec["target_va"];assert slot not in slots or slots[slot]==target;slots[slot]=target
    for slot,target in d["job_slots"]:
        assert slot not in slots or slots[slot]==target;slots[slot]=target
    length=3;source=b"N/A\0";source_at=bias+LITERAL
    desc=0;outer=HANDLE+0x88
    reentrant=mode in (4,6);sel=bias+0x25000000 if mode&1 else 0
    sent=bias+SENT;heap=HEAP+(seed%4)*8
    rep=heap+24;internal=heap+128+24;mutex=heap+256+24
    private=heap+384+24 if kind else HANDLE
    receiver=private+0x30;attr=SP-0x50-0x60-0x80+0x28
    opaque=0x65430000|seed
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(768));handle=bytearray((seed+i*19)&255 for i in range(256))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,0x40c00000,4);put(node,40,4000+seed)
    src=bytearray((i*11+seed*7)&255 for i in range(128));step=bytearray(40);ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(2)]
    patterns=[(0,0,0,0),(bias+jc.WAIT,0,0,0),(0,1,0,0),(0,0,bias+jc.WAIT,0),(0,0,0,1),(0,0x124,0,0x80),(bias+jc.WAIT,2,bias+jc.SET_STEP,4),(0,0x200,0,0x400)]
    for i,x in enumerate((*patterns[mode],0xf00100+seed*8)):put(step,8*i,x,8)
    default=not(patterns[mode][0] or patterns[mode][1]&1 or patterns[mode][2] or patterns[mode][3]&1)
    ptrs=[CONTROLS[0],CONTROLS[1] if mode&1 else 0]
    counts=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31)
    for j,c in enumerate(ctrls):
        put(c,8,counts[mode]-j if counts[mode]>1 else 1,4);put(src,8+8*j,ptrs[j],8)
    put(ctrls[0],16,0xf10100+seed*8,8)
    put(src,0,bias+d["member_point"],8)
    timeout=(seed*0x102030405+0x123456789)&0xffffffffffffffff
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),source_at:source,sent:bytes(32),bias+TERMINAL:bytes(1),bias+cow.GOT:sel.to_bytes(8,"little"),JOB_SOURCE:bytes(src),JOB_STEP:bytes(step),CONTROLS[0]:bytes(ctrls[0]),CONTROLS[1]:bytes(ctrls[1])}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];copies=[];lengths=[];allocations=[];pthread_events=[]
    def store(p,v,n=8):
        at=HEAP if HEAP<=p<p+n<=HEAP+768 else HANDLE
        assert at<=p<p+n<=at+len(expected[at])
        put(expected[at],p-at,v,n);wr.update(span(p,n))
    def allocate(h,size):
        total=size+28;ptr=h+24
        assert h%4==0 and 0<size<=176 and HEAP<=h<ptr+size<=HEAP+768
        allocations.append((h,size));events.extend([(1,bias+MUTEX,0,0,0),(2,total,0,0,h),(3,h,0,24,h),(5,bias+MUTEX,0,0,0)])
        for off,val,n in ((0,h,8),(8,total,4),(12,4,4),(16,0x40c00000,4),(20,0,4)):put(expected[HEAP],h-HEAP+off,val,n)
        wr.update(span(h,24));rd.update(span(bias+G,32));wr.update(span(bias+G,24))
        for off,inc in ((0,1),(8,1),(16,size)):put(expected[bias+G],off,get(expected[bias+G],off)+inc)
        rd.update(span(h+8,4)|span(COUNTER+36,1))
        if reentrant:
            rd.update(span(COUNTER+32,4));wr.update(span(COUNTER+32,4));put(expected[COUNTER],32,get(expected[COUNTER],32,4)+size+4,4)
        else:
            rd.update(span(h+12,8)|span(COUNTER+56,8)|span(NODE+16,8)|span(NODE+32,4)|span(NODE+40,8))
            wr.update(span(COUNTER+36,1)|span(NODE+40,8));put(expected[NODE],40,get(expected[NODE],40)+size)
    store(HANDLE,bias+d["wait_point"],8);store(HANDLE+8,0,4);store(HANDLE+12,1,4);store(HANDLE+16,timeout)
    if default:
        for i,x in enumerate((0x30,1,0,0,bias+d["default_desc"])):store(HANDLE+0x18+8*i,x)
    else:
        expected[HANDLE][0x18:0x40]=step;wr|=span(HANDLE+0x18,40)
    store(HANDLE+0x40,0,4);store(HANDLE+0x44,0,1);store(HANDLE+0x45,0,1)
    store(HANDLE+0x48,bias+d["member_point"])
    rd|=span(JOB_SOURCE+8,16)|span(HANDLE+0x50,16)|span(CONTROLS[0]+16,8)|span(JOB_STEP,32 if default else 40)
    for j,ptr in enumerate(ptrs):
        store(HANDLE+0x50+8*j,ptr)
        if ptr:rd|=span(ptr+8,4);wr|=span(ptr+8,4);put(expected[ptr],8,get(expected[ptr],8,4)+1,4)
    for off in range(0x60,0x88,8):store(HANDLE+off,0)
    allocate(heap+384,176);store(outer,bias+d["base_point"]);store(outer+8,private);rd|=span(outer+8,8)|span(private+8,4)
    store(private,bias+d["private_point"]);store(private+8,kind,4);store(private+16,desc)
    store(private+24,0,8);store(private+32,0)
    # Null SmartPtr constructors still execute their typed atomic exchange.
    rd|=span(private+32,8)|span(private+0x68,8)
    # ErrorDetails delegates to the original string constructor.
    lengths.append((source_at,3));allocate(heap,28)
    store(rep,3);store(rep+8,3);store(rep+16,0,4)
    expected[HEAP][rep-HEAP+24:rep-HEAP+28]=source;wr|=span(rep+24,4)
    rd|=span(rep+16,4)|span(bias+TERMINAL,1)|span(bias+cow.GOT,8);copies.append((rep+24,source_at,3))
    allocate(heap+128,24)
    store(internal,bias+d["internal_point"]);store(internal+8,1,4);store(internal+16,rep+24)
    rd|=span(internal+8,4)|span(receiver,8);store(receiver,internal)
    store(private+0x28,0x7fffffff,4);store(private+0x38,0);store(private+0x40,0xffffffff,4)
    allocate(heap+256,56)
    # Explicit synthetic opaque pthread output, not host mutex layout.
    put(expected[HEAP],mutex-HEAP+4,opaque,4)
    store(mutex+48,bias+0x187df08)
    store(private+0x48,mutex)
    for off in (0x50,0x58,0x60,0x68):store(private+off,0)
    store(private+0x70,0,1)
    store(private+0x80,0,4);store(private+0x88,0);store(private+0x90,private+0x80);store(private+0x98,private+0x80);store(private+0xa0,0);store(private+0xa8,0,1)
    args=[HANDLE,JOB_SOURCE,JOB_STEP,timeout]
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
        if pc==0x1406290:
            want=internal if trace.count(0x1406290)==1 else private
            if uc.reg_read(regs[0])!=want:return fail(("inc_receiver",seed,want))
        if pc==PRIVATE and (uc.reg_read(regs[0]),uc.reg_read(regs[1]))!=(private,desc):return fail(("private_arguments",seed))
        if pc==BASE and (uc.reg_read(regs[0]),uc.reg_read(regs[1]))!=(outer,0):return fail(("base_arguments",seed))
        if pc==d["job_root"] and [uc.reg_read(regs[i]) for i in range(4)]!=args:return fail(("job_arguments",seed))
        if pc==jc.STEP_INIT and trace.count(jc.STEP_INIT)==2+default and [uc.reg_read(regs[i]) for i in range(4)]!=[HANDLE+0x60,0,0,0]:return fail(("wait_step_arguments",seed))
        if pc==cs.CRITICAL and [uc.reg_read(regs[i]) for i in range(3)]!=[mutex,bias+0x187df08,0x40]:return fail(("critical_arguments",seed))
        if pc==0x1512adc or pc==0x151b60c:
            sz,ln=(56,0x1aa) if pc==0x1512adc else (176,0x64)
            if [uc.reg_read(regs[i]) for i in range(6)]!=[sz,4,2,0x40c00000,bias+0x187de60,ln]:return fail(("typed_alloc_arguments",seed,pc))
        if pc not in ep:return
        rec=ep[pc];lr=uc.reg_read(regs[30]);site=lr-bias-4
        if rec["symbol"] in ("pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init"):
            if trace[-5:-1]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at or edges.get(site)!=rec["branch_va"]:return fail(("pthread_identity",site))
            i=len(pthread_events)
            specs=[("pthread_mutexattr_init",24,[attr],0),("pthread_mutexattr_settype",36,[attr,1],1),("pthread_mutex_init",48,[mutex+4,attr],opaque)]
            if i>=3:return fail(("extra_pthread_call",site))
            sym,off,argv,val=specs[i]
            if rec["symbol"]!=sym or site!=cs.MUTEX+off or [uc.reg_read(regs[j]) for j in range(len(argv))]!=argv:return fail(("pthread_arguments",site,argv))
            if i and bytes(uc.mem_read(attr,4))!=(i-1).to_bytes(4,"little"):return fail(("attr_input",i))
            atwrite=attr if i<2 else mutex+4
            uc.mem_write(atwrite,val.to_bytes(4,"little"))
            if i<2:stack_writes.update(span(attr,4))
            pthread_events.append([i+1,argv[0],argv[1] if i else 0,atwrite,val])
            uc.reg_write(regs[0],0);return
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
    u.emu_start(bias+va,STOP,count=16384)
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events
    assert actual_events==events and copy_events==copies and length_events==lengths and pthread_events==[[1,attr,0,attr,0],[2,attr,1,attr,1],[3,mutex+4,attr,mutex+4,opaque]]
    assert trace.count(CREATE)==int(bool(length)) and trace.count(A)==len(allocations) and trace.count(F)==0
    assert trace.count(cow.INTERNAL)==trace.count(cow.RETAIN)==trace.count(cow.DISPOSE)==1
    assert trace.count(cow.ADD)==trace.count(cow.EXCHANGE)==int(bool(length))
    assert trace.count(0x14066d8)==trace.count(0x14066a8)==int(bool(length) and bool(sel))
    assert trace.count(0x1406740)==trace.count(0x1406704)==int(bool(length) and not sel)
    assert trace.count(0x1406290)==trace.count(0x1406124)==1+kind and trace.count(0x122962c)==1
    assert trace.count(STRING)==trace.count(ERROR)==trace.count(PRIVATE)==trace.count(cs.CRITICAL)==trace.count(cs.MUTEX)==1 and trace.count(BASE)==kind
    assert trace.count(0x15162a0)==trace.count(0x151bcb0)==trace.count(0x1641bd8)==1
    assert trace.count(0x151156c)==trace.count(0x151b710)==1 and trace.count(0x151b64c)==kind
    assert trace.count(jc.ac.CAS)==sum(bool(p) for p in ptrs) and trace.count(jc.STEP_INIT)==2+default
    assert (jc.JOB+196 in trace)==default and (jc.JOB+236 in trace)==(not default)
    assert trace.count(d["job_root"])==1 and trace.index(d["job_root"])<trace.index(BASE)
    assert not set(trace)&{va+128,va+136,jc.JOB+252,jc.JOB+260}
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc==cow.INTERNAL+36:expected_slots|=span(bias+d["internal_got"],8)
        for site,slot in d["vptr_loads"]:
            if pc==site:expected_slots|=span(bias+slot,8)
        if pc==cow.REF+28:expected_slots|=span(bias+d["ref_got"],8)
        if pc in (0x15b5b4c,):expected_slots|=span(bias+SENT_SLOT,8)
        if pc==0x155ea08:expected_slots|=span(bias+TERMINAL_SLOT,8)
        if pc in (0x1401118,0x1401128,0x14011a0,0x14011b0):expected_slots|=span(bias+0x1df9270,8)
        if pc in (0x1401134,0x1401144):expected_slots|=span(bias+0x1dfc260,8)
        if pc in (0x1401154,0x1401164):expected_slots|=span(bias+0x1dfd400,8)
        if pc in (0x1401b04,0x1401cc0):expected_slots|=span(bias+0x1dff458,8)
    assert slot_reads==expected_slots
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in expected.items())
    vals=[va,seed,bias,heap,int(reentrant),int(bool(sel)),d["internal_point"]+bias,d["private_point"]+bias,d["base_point"]+bias,attr,opaque,bias+d["wait_point"],bias+d["member_point"],bias+d["default_desc"],timeout,*[x for b in regions.values() for x in b]]
    out=[*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e],len(copies),*[x for e in copies for x in e],len(lengths),*[x for e in lengths for x in e],len(pthread_events),*[x for e in pthread_events for x in e]]
    return vals+out,dict(seed=seed,mode=mode,bias=bias,default_step=default,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,copy_events=copy_events,length_events=length_events,pthread_events=pthread_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA)
    prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA)
    extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    dep=load_json(a.dependencies/"string-surface-dependency-inspection.json",cow.INSPECT_SHA)
    atomic=load_json(a.atomic/"string-cow-atomic-inspection.json",cow.ATOMIC_SHA)
    prev=load_json(a.previous/"custom-cow-string-families-evidence.json","53f8da9c25ab7db1ccb0fe0613748f6349dc67b1b2cafc7a284a17e688ee391c")
    alloc=load_json(a.allocation/"custom-string-allocation-evidence.json","4ae246b7a2b5fde47c57c5ba4e7b746763d3ce08855e8e7cca8add974e6120dc")
    strings=load_json(a.strings/"string-error-constructors-evidence.json","13383a0220d91a24c649ae83acb6f0ce998ae707f85600e1962c20a2a8b30b46")
    jobdep=load_json(a.jobdep/"job-game-dependency-inspection.json",cs.INSPECT_SHA)
    mutex=load_json(a.mutex/"critical-section-constructors-evidence.json","5699e57981741a4a7569ffdb3777369ab5fcfc0b6ace57978af75734b40a5440")
    leaf=load_json(a.leaf/"manifest.json","4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303")
    calls=load_json(a.calls/"closure-manifest.json","b8a8048ed388327a7a8d7d6f9fe0b241b4ba0ecf18df325f4469aec02b2a6699")
    private=load_json(a.private/"async-private-construction-evidence.json","550eb29c1f07c635b312b39e5cf94a704b005ae60f1f78b4342f04382e479949")
    jobhelpers=load_json(a.jobhelpers/"copy-constructor-dependency-inspection.json",jc.ac.INSPECT_SHA)
    copy=load_json(a.copy/"async-result-copy-families-evidence.json",jc.PRIOR_SHA)
    job=load_json(a.job/"job-async-constructors-evidence.json","2c09c94ecfa39a52c28b43090f8f4c8c1652fca2b3bcbd0dffa56de2b59748bd")
    desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,alloc,cow.current(a.old),strings,jobdep,mutex,tc.current_catalog(a.old165),leaf,calls,private,jobhelpers,copy,job)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"job-async-wait-constructors-fixtures.txt").open("w") as f:
        f.write("gt403-job-async-wait-constructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="JobAsyncWaitConstructorsModel::Construct",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16634629881,inspection_artifact=INSPECTION,private_artifact=16635838826,job_artifact=16627732884,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"job-async-wait-constructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==67 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","old165","inspection","closure","fde","dependencies","atomic","previous","allocation","strings","jobdep","mutex","leaf","calls","private","jobhelpers","copy","job","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
