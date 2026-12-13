#!/usr/bin/env python3
"""Typed JobUbiservicesCall copy-base construction. Exact typed JobAsyncWait base,
FacadeInterface copy with original singleton refresh, allocating HttpResponse AsyncResult,
and null auto_ptr members. Original eleven allocation events (44 imports),
both Job Step paths and conditional refcounts, exact relocation and RTTI.
No live network operation, lazy client creation, actual synchronization,
failure, terminal release or unwind."""
from job_async_wait_constructors import *
import job_async_wait_constructors as jw
import facade_construction as fc
import facade_copy_construction as fcc
import http_async_construction as ha
import http_default_construction as hd
import typed_async_storage as ts
GROUP="279bb754f6c612fc7a039844606603a2e8f75faf9440e59c36316b020a7e8088"
FAC=0xe10100
MANAGER=0xe20100
PROFILE=0xe30100
INSTANCES=0xe40100
SESSION=0xe50100
POPULATION=0xe60100
SOURCE=0xe70100
def derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,jobdep,mutex,old165,leaf,calls,private,jobhelpers,copy,job,wait,typed,current,current_old,http,http_async,facade,copy_inspection,facade_copy,prior_call):
    wd,wrows,raw,edges,slots,bindings,wp,excluded=jw.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,jobdep,mutex,old165,leaf,calls,private,jobhelpers,copy,job)
    assert not excluded and wait["common"]==canon(wp) and not wait["rejected"] and {m["va"] for m in wait["models"]}==set(wd)
    for m in wait["models"]:
        v=m["va"];assert m["descriptor"]==canon(wd[v]) and m["body_sha256"]==digest(raw[v]) and m["native_cases"]==16 and current[v]["semantic_model"]=="JobAsyncWaitConstructorsModel::Construct"
    ad,arows,araw,ae,asl,ab,apf=ha.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,jobdep,mutex,old165,leaf,calls,private,typed,current,current_old,http)
    fd,frows,fraw,fe,fsl,fb,fp=fcc.derive(data,rank,prior,extra,native,inspection,atomic,previous,allocation,old,strings,typed,current,current_old,leaf,calls,http,facade,copy_inspection)
    assert prior_call["native_cases"]==960 and not prior_call["rejected"] and len(prior_call["models"])==60 and len(prior_call["structural_rejections"])==7
    previous_roots={m["va"] for m in prior_call["models"]};negative={m["va"]:m for m in prior_call["structural_rejections"]}
    for report,desc,bodies,proof in ((http_async,ad,araw,apf),(facade_copy,fd,fraw,fp)):
        assert report["common"]==canon(proof) and not report["rejected"] and {m["va"] for m in report["models"]}==set(desc)
        for m in report["models"]:
            v=m["va"];assert m["descriptor"]==canon(desc[v]) and m["body_sha256"]==digest(bodies[v]) and m["native_cases"]==16
    for dst,src in ((raw,araw),(edges,ae),(slots,asl),(bindings,ab),(raw,fraw),(edges,fe),(slots,fsl),(bindings,fb)):
        for k,v in src.items():
            assert k not in dst or dst[k]==v;dst[k]=v
    image,text,symbols=cs.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current);types=unique_defined(image,"_ZTI")
    for v in (0x15193f0,0x1566c28):
        r=p.deps[v];b=p.exact(r);assert len(b)==32 and not r["edges"] and current[v]["machine_lift"]=="generated"
        assert digest(b)=="5e38053ee3400af4ee9d7c9fb66cafdf49a3a9374b0b405533032282038d7b03"
        if v in raw:assert raw[v]==b
        raw[v]=b
    g=p.groups[GROUP];assert len(g["members"])==67
    models={};rows={};excluded=[];skipped=set()
    for r in g["members"]:
        v=r["va"];p.new(r);b=p.exact(r);raw[v]=b;assert len(b)==192 and rb.normalized(b,72,76,[48,64,100,116,132,152,168,176])==GROUP
        es={e["offset"]:p.binding(r,b,e["offset"]) for e in r["edges"]}
        assert set(es)=={48,64,100,116,132,152,168,176}
        assert es[100]["target_va"]==ha.C1 and es[116]["target_va"]==0x15193f0 and es[132]["target_va"]==0x1566c28
        if es[64]["target_va"]==fc.FACADE:
            assert v in previous_roots
            skipped.add(v);continue
        assert es[64]["target_va"]==fcc.COPY and es[64]["symbol"]=="_ZN11ubiservices15FacadeInterfaceC2ERKS0_"
        assert v in negative and negative[v]["binding"]==es[64] and negative[v]["body_sha256"]==digest(b)
        assert es[152]["target_va"]==0x142779c and es[176]["symbol"]=="_Unwind_Resume"
        waitv=es[48]["target_va"];w=wd[waitv];owner=r["name"].rsplit("::JobUbiservicesCall(",1)[0];assert w["vtable"]["owner"]==owner.replace("JobUbiservicesCall<","JobAsyncWait<",1)
        dv=es[168]["target_va"];assert es[168]["symbol"].endswith("D2Ev") and es[168]["symbol"] in [a for _,a in symbols[dv]] and current[dv]["defined_symbol"]=="1" and current[dv]["name"]==w["vtable"]["owner"]+"::~JobAsyncWait()"
        aliases=r["aliases"];assert len(aliases)==2 and all(re.search(r"C[12]ERK",a) for a in aliases) and len({re.sub(r"C[12]E","C_E",a) for a in aliases})==1
        aw,lw=struct.unpack_from("<II",b,72);assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);got=((v+72)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        gp=exact_pointer(image,got,p.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=p.vt[sym];at=tab["va"];assert ed.virt.demangle([sym])[sym]=="vtable for "+owner and tab["size"]>=24 and at%8==0
        assert image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and struct.unpack_from("<II",b,80)==(0x91004021,0xf9000001)
        rt="_ZTI"+sym[4:];tr=exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in p.types
        path=p.path(rt,w["vtable"]["rtti"]);assert path
        secondary=[q for q in p.types[rt]["bases"] if q["typeinfo"]["symbol"]=="_ZTIN11ubiservices15FacadeInterfaceE"]
        assert len(secondary)==1 and not secondary[0]["virtual"] and secondary[0]["encoded_offset"]==0x98
        vp=dict(owner=owner,got=got,table=at,point=at+16,rtti=rt,relocation=gp,rtti_relocation=tr,secondary_base=secondary[0])
        h=ad[ha.C1];f=fd[fcc.COPY]
        assert h["internal_point"]==f["internal_point"]==w["internal_point"]
        je=dict(w["job_edges"]);jb={r["branch_va"]:r for r in w["job_bindings"]};js=dict(w["job_slots"]);js[got]=at
        for off in (48,64,100,116,132):
            rec=es[off];branch=rec["branch_va"];stub=image.file_bytes(branch,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if branch in raw:assert raw[branch]==stub
            raw[branch]=stub;assert branch not in jb or jb[branch]==rec;jb[branch]=rec;je[v+off]=branch
        d=dict(w);d.update(wait_root=waitv,final_point=vp["point"],http_point=h["final_point"],storage_point=h["storage_point"],response_point=h["response_point"],closure=sorted(set(w["closure"])|set(h["closure"])|set(f["closure"])|{v,0x15193f0,0x1566c28}),job_edges=sorted(je.items()),job_bindings=list(jb.values()),job_slots=sorted(js.items()),vptr_loads=w["vptr_loads"]+h["vptr_loads"]+[(v+76,got)],dead_sites=sorted(set(h["dead_sites"])|set(f["dead_sites"])|{v+152,v+168,v+176,waitv+128,waitv+136,jc.JOB+252,jc.JOB+260}),vtable=vp,rtti_path=path,root_bindings=es,wait_descriptor=w)
        models[v]=d;rows[v]=r
    assert len(models)==7 and set(models)==set(negative) and skipped==previous_roots and not excluded
    return models,rows,raw,edges,slots,bindings,dict(wait_common=wp,http_common=apf,facade_copy_common=fp,wait_artifact=16636835979,http_async_artifact=16657603299,facade_copy_artifact=16658129824,prior_call_artifact=16658264352),excluded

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
    receiver=private+0x30;attr=SP-0x50-0x50-0x60-0x80+0x28
    heap2=heap+768;rep2=heap2+24;internal2=heap2+128+24;mutex2=heap2+256+24;private2=heap2+384+24;typed=heap2+640+24;empty_content=heap2+800+24;fac_content=heap+640+24;outer2=HANDLE+0xb8
    opaque=0x65430000|seed
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(2048));handle=bytearray((seed+i*19)&255 for i in range(256))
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
    facade=bytearray((seed*19+i*11)&255 for i in range(208));manager=bytearray((seed*13+i*9)&255 for i in range(112));profile=bytearray((seed*7+i*3)&255 for i in range(72));instances=bytearray((seed*5+i*17)&255 for i in range(256));session=bytearray((seed*7+i*11)&255 for i in range(32));population=bytearray((seed*17+i*3)&255 for i in range(32))
    session_ptr=SESSION if mode&1 else 0;pop_ptr=POPULATION if mode&2 else 0
    count=(1,3,7,17,99,0x7ffffffb,0x7ffffffc,0x7ffffffe)[mode]
    put(facade,8,count,4);put(facade,0x60,PROFILE);put(facade,0xc0,MANAGER)
    put(manager,0x60,session_ptr);put(profile,0x28,0);put(instances,0xf0,pop_ptr)
    put(session,8,count,4);put(population,8,count,4)
    copy_source=bytearray((seed*23+i*7)&255 for i in range(32));put(copy_source,0,FAC);put(copy_source,8,session_ptr)
    put(manager,0x60,0 if session_ptr else SESSION);put(copy_source,16,0xe80100);put(copy_source,24,0xe90100)
    singleton=bias+fc.SINGLETON
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),source_at:source,sent:bytes(32),bias+TERMINAL:bytes(1),bias+cow.GOT:sel.to_bytes(8,"little"),JOB_SOURCE:bytes(src),JOB_STEP:bytes(step),CONTROLS[0]:bytes(ctrls[0]),CONTROLS[1]:bytes(ctrls[1]),FAC:bytes(facade),MANAGER:bytes(manager),PROFILE:bytes(profile),INSTANCES:bytes(instances),SESSION:bytes(session),POPULATION:bytes(population),singleton:INSTANCES.to_bytes(8,"little"),SOURCE:bytes(copy_source)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=set();wr=set();events=[];copies=[];lengths=[];allocations=[];pthread_events=[]
    def store(p,v,n=8):
        at,=[a for a,x in expected.items() if a<=p<p+n<=a+len(x)]
        put(expected[at],p-at,v,n);wr.update(span(p,n))
    def allocate(h,size):
        total=size+28;ptr=h+24
        assert h%4==0 and 0<size<=176 and HEAP<=h<ptr+size<=HEAP+2048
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
    # FacadeInterface at +0x98, exact initialized getter/copy branches.
    def retain(p):
        if p:rd.update(span(p+8,4));store(p+8,count+1,4)
    retain(FAC);store(HANDLE+0x98,FAC);retain(session_ptr);retain(pop_ptr)
    store(HANDLE+0xa0,session_ptr);store(HANDLE+0xa8,pop_ptr)
    rd|=span(HANDLE+0x98,24)|span(SOURCE,16)|span(singleton,8)|span(INSTANCES+0xf0,8)|span(FAC+0x60,8)|span(PROFILE+0x28,8)
    allocate(heap+640,24);store(fac_content,bias+d["internal_point"]);store(fac_content+8,1,4);store(fac_content+16,sent+24);store(HANDLE+0xb0,fac_content)
    rd|=span(fac_content+8,4)|span(HANDLE+0xb0,8)
    # Complete typed HttpResponse AsyncResult C1 at +0xb8, a second
    # independent initialized private state in a disjoint allocation range.
    store(HANDLE,bias+d["final_point"])
    allocate(heap2+384,176);store(outer2,bias+d["http_point"]);store(outer2+8,private2);rd|=span(outer2+8,8)|span(private2+8,4)
    store(private2,bias+d["private_point"]);store(private2+8,1,4);store(private2+16,0)
    store(private2+24,0);store(private2+32,0);rd|=span(private2+32,8)|span(private2+0x68,8)
    lengths.append((source_at,3));allocate(heap2,28)
    store(rep2,3);store(rep2+8,3);store(rep2+16,0,4)
    expected[HEAP][rep2-HEAP+24:rep2-HEAP+28]=source;wr|=span(rep2+24,4)
    rd|=span(rep2+16,4)|span(bias+TERMINAL,1)|span(bias+cow.GOT,8);copies.append((rep2+24,source_at,3))
    allocate(heap2+128,24)
    store(internal2,bias+d["internal_point"]);store(internal2+8,1,4);store(internal2+16,rep2+24)
    rd|=span(internal2+8,4)|span(private2+0x30,8);store(private2+0x30,internal2)
    store(private2+0x28,0x7fffffff,4);store(private2+0x38,0);store(private2+0x40,0xffffffff,4)
    allocate(heap2+256,56)
    put(expected[HEAP],mutex2-HEAP+4,opaque,4);store(mutex2+48,bias+0x187df08)
    store(private2+0x48,mutex2)
    for off in (0x50,0x58,0x60,0x68):store(private2+off,0)
    store(private2+0x70,0,1)
    store(private2+0x80,0,4);store(private2+0x88,0);store(private2+0x90,private2+0x80);store(private2+0x98,private2+0x80);store(private2+0xa0,0);store(private2+0xa8,0,1)
    allocate(heap2+640,104);store(outer2+16,typed)
    rd|=span(outer2+16,8)|span(typed+8,4)
    store(typed,bias+d["storage_point"]);store(typed+8,1,4)
    resp=typed+16;head=resp+8;m=head+8
    store(resp,bias+d["response_point"]);store(m+8,0,4);store(m+16,0);store(m+24,m+8);store(m+32,m+8);store(m+40,0)
    allocate(heap2+800,24);store(empty_content,bias+d["internal_point"]);store(empty_content+8,1,4);store(empty_content+16,sent+24)
    store(head+56,empty_content);rd|=span(empty_content+8,4)|span(head+56,8)
    store(resp+72,0,4);store(resp+76,0,4);store(resp+80,0);rd|=span(resp+80,8)
    store(HANDLE+0xd0,0);store(HANDLE+0xd8,0)
    args=[HANDLE,JOB_SOURCE,SOURCE,JOB_STEP,timeout]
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
        if pc==cow.RETAIN and uc.reg_read(regs[0])!=(rep,rep2)[trace.count(cow.RETAIN)-1]:return fail(("retain_rep",seed))
        if pc==cow.DISPOSE:
            rp=(rep,rep2)[trace.count(cow.DISPOSE)-1]
            if uc.reg_read(regs[0])!=rp:return fail(("dispose_rep",seed))
            if get(bytes(uc.mem_read(rp+16,4)),0,4)!=1:return fail(("not_nonterminal_temporary",seed))
        if pc==0x1406290:
            want=(internal,private,fac_content,internal2,private2,empty_content,typed)[trace.count(0x1406290)-1]
            if uc.reg_read(regs[0])!=want:return fail(("inc_receiver",seed,want))
        if pc==PRIVATE and (uc.reg_read(regs[0]),uc.reg_read(regs[1]))!=((private,private2)[trace.count(PRIVATE)-1],0):return fail(("private_arguments",seed))
        if pc==BASE and (uc.reg_read(regs[0]),uc.reg_read(regs[1]))!=((outer,outer2)[trace.count(BASE)-1],0):return fail(("base_arguments",seed))
        if pc==d["job_root"] and [uc.reg_read(regs[i]) for i in range(4)]!=[HANDLE,JOB_SOURCE,JOB_STEP,timeout]:return fail(("job_arguments",seed))
        if pc==jc.STEP_INIT and trace.count(jc.STEP_INIT)==2+default and [uc.reg_read(regs[i]) for i in range(4)]!=[HANDLE+0x60,0,0,0]:return fail(("wait_step_arguments",seed))
        if pc==cs.CRITICAL and [uc.reg_read(regs[i]) for i in range(3)]!=[(mutex,mutex2)[trace.count(cs.CRITICAL)-1],bias+0x187df08,0x40]:return fail(("critical_arguments",seed))
        if pc==0x1512adc or pc==0x151b60c:
            sz,ln=(56,0x1aa) if pc==0x1512adc else (176,0x64)
            if [uc.reg_read(regs[i]) for i in range(6)]!=[sz,4,2,0x40c00000,bias+0x187de60,ln]:return fail(("typed_alloc_arguments",seed,pc))
        if pc==d["wait_root"] and [uc.reg_read(regs[i]) for i in range(4)]!=[HANDLE,JOB_SOURCE,JOB_STEP,timeout]:return fail(("wait_arguments",seed))
        if pc==fcc.COPY and [uc.reg_read(regs[i]) for i in range(2)]!=[HANDLE+0x98,SOURCE]:return fail(("facade_copy_arguments",seed))
        if pc==0x14a9414 and uc.reg_read(regs[0])!=SOURCE:return fail(("source_facade_getter",seed))
        if pc==0x1454cc8 and uc.reg_read(regs[0])!=FAC:return fail(("const_profile_getter",seed))
        if pc==fc.CLIENT and [uc.reg_read(regs[i]) for i in range(2)]!=[FAC,FAC+0x60]:return fail(("client_arguments",seed))
        if pc==fc.POP_HEADER and [uc.reg_read(regs[i]) for i in (0,8)]!=[PROFILE+0x28,HANDLE+0xb0]:return fail(("header_arguments",seed))
        if pc==ha.C1 and [uc.reg_read(regs[i]) for i in range(2)]!=[outer2,0]:return fail(("http_arguments",seed))
        if pc==hd.CONTENT and uc.reg_read(regs[0])!=(fac_content,empty_content)[trace.count(hd.CONTENT)-1]:return fail(("empty_content_receiver",seed))
        if pc==0x15702d4 and [uc.reg_read(regs[i]) for i in range(6)]!=[104,4,2,0x40c00000,bias+0x18932c8,13]:return fail(("http_alloc_arguments",seed))
        if pc in (0x15193f0,0x1566c28) and [uc.reg_read(regs[i]) for i in range(2)]!=[HANDLE+(0xd0 if pc==0x15193f0 else 0xd8),0]:return fail(("null_owner_arguments",seed))
        if pc not in ep:return
        rec=ep[pc];lr=uc.reg_read(regs[30]);site=lr-bias-4
        if rec["symbol"] in ("pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init"):
            if trace[-5:-1]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at or edges.get(site)!=rec["branch_va"]:return fail(("pthread_identity",site))
            k=len(pthread_events)
            if k>=6:return fail(("extra_pthread_call",site))
            i=k%3;mx=(mutex,mutex2)[k//3]
            specs=[("pthread_mutexattr_init",24,[attr],0),("pthread_mutexattr_settype",36,[attr,1],1),("pthread_mutex_init",48,[mx+4,attr],opaque)]
            sym,off,argv,val=specs[i]
            if rec["symbol"]!=sym or site!=cs.MUTEX+off or [uc.reg_read(regs[j]) for j in range(len(argv))]!=argv:return fail(("pthread_arguments",site,argv))
            if i and bytes(uc.mem_read(attr,4))!=(i-1).to_bytes(4,"little"):return fail(("attr_input",i))
            atwrite=attr if i<2 else mx+4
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
    u.emu_start(bias+va,STOP,count=32768)
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events and copy_events==copies and length_events==lengths
    assert pthread_events==[[i+1,argv[0],argv[1],at,val] for mx in (mutex,mutex2) for i,(argv,at,val) in enumerate([((attr,0),attr,0),((attr,1),attr,1),((mx+4,attr),mx+4,opaque)])]
    assert trace.count(CREATE)==2 and trace.count(A)==len(allocations)==11 and trace.count(F)==0
    assert trace.count(cow.INTERNAL)==trace.count(cow.RETAIN)==trace.count(cow.DISPOSE)==2
    assert trace.count(cow.ADD)==trace.count(cow.EXCHANGE)==2
    assert trace.count(0x14066d8)==trace.count(0x14066a8)==2*int(bool(sel))
    assert trace.count(0x1406740)==trace.count(0x1406704)==2*int(not sel)
    assert trace.count(0x1406290)==trace.count(0x1406124)==7 and trace.count(0x122962c)==4
    assert trace.count(STRING)==trace.count(ERROR)==trace.count(PRIVATE)==trace.count(cs.CRITICAL)==trace.count(cs.MUTEX)==trace.count(BASE)==2
    assert trace.count(0x15162a0)==trace.count(0x151bcb0)==trace.count(0x1641bd8)==2
    assert trace.count(0x151156c)==trace.count(0x151b710)==trace.count(0x151b64c)==2
    assert trace.count(jc.ac.CAS)==1+sum(bool(p) for p in ptrs)+int(bool(session_ptr))+int(bool(pop_ptr))
    assert trace.count(jc.STEP_INIT)==2+default
    assert (jc.JOB+196 in trace)==default and (jc.JOB+236 in trace)==(not default)
    assert trace.count(d["job_root"])==trace.count(d["wait_root"])==trace.count(fcc.COPY)==trace.count(fc.CLIENT)==trace.count(fc.POP_HEADER)==trace.count(ha.C1)==1
    assert trace.count(hd.EMPTY)==trace.count(hd.CONTENT)==trace.count(hd.DEFAULT_STRING)==2
    assert trace.count(hd.HEADER)==trace.count(hd.RESPONSE)==trace.count(hd.STORAGE)==1
    assert trace.count(0x15193f0)==trace.count(0x1566c28)==1
    assert trace.index(d["wait_root"])<trace.index(fcc.COPY)<trace.index(ha.C1)
    assert trace.count(fc.FACADE)==trace.count(0x1454afc)==0
    assert trace.count(0x1513748)==trace.count(0x156081c)==trace.count(0x14a9414)==trace.count(0x1454cc8)==1
    assert not set(trace)&set(d["dead_sites"])
    # Exact expected relocation reads from executed original load sites:
    # each active PLT loads its one JUMP_SLOT; global pair load is explicit.
    expected_slots=set()
    for pc in trace:
        if pc in bindings:expected_slots|=span(bias+bindings[pc]["slot_va"],8)
        if pc in (cow.INTERNAL+36,hd.CONTENT+32):expected_slots|=span(bias+d["internal_got"],8)
        if pc==0x1414ee4:expected_slots|=span(bias+fc.SINGLETON_SLOT,8)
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
    vals=[va,seed,bias,heap,int(reentrant),int(bool(sel)),d["internal_point"]+bias,d["private_point"]+bias,d["base_point"]+bias,attr,opaque,bias+d["wait_point"],bias+d["member_point"],bias+d["default_desc"],timeout,bias+d["final_point"],bias+d["http_point"],bias+d["storage_point"],bias+d["response_point"],*[x for b in regions.values() for x in b]]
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
    wait=load_json(a.wait/"job-async-wait-constructors-evidence.json","9c49496eac96f5b846134edd633d97e77ddfd6165f1d8358f6364e8a0f01d1ce")
    typed=load_json(a.typed/"typed-async-dependency-inspection.json",ts.TYPED_SHA)
    http=load_json(a.http/"http-default-construction-evidence.json","1ef336f408e1dd28e2ad929d7e64ab0d115b4224a0f7b98d6a506a8d9088b163")
    http_async=load_json(a.http_async/"http-async-construction-evidence.json","8ecb738e46b1f79daca7d36ca7f35642cac3e0d50ff52b22e07cec2506f87769")
    facade=load_json(a.facade/"facade-construction-evidence.json","46c0451d27d7163e25d70ae62c9540b6a47fc0d8aff8def09800b844b1b75cfb")
    copy_inspection=load_json(a.copy_inspection/"facade-copy-dependency-inspection.json",fcc.COPY_SHA)
    facade_copy=load_json(a.facade_copy/"facade-copy-construction-evidence.json","0bae686c8b2a6e87faee609690e0be540c2d599ff05c4b93c306d92f96a7ce52")
    prior_call=load_json(a.prior_call/"job-ubiservices-call-constructors-evidence.json","d129951518bd34946a48c27f2ca6ccff3e60f7bbed16f3a7e68f5f53873e4e21")
    desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,load168(a.catalog),dep,atomic,prev,alloc,cow.current(a.old),strings,jobdep,mutex,tc.current_catalog(a.old165),leaf,calls,private,jobhelpers,copy,job,wait,typed,hd.current170(a.current170),ts.current169(a.current),http,http_async,facade,copy_inspection,facade_copy,prior_call)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"job-ubiservices-copy-constructors-fixtures.txt").open("w") as f:
        f.write("gt403-job-ubiservices-copy-constructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="JobUbiservicesCopyConstructorsModel::Construct",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=hd.CATALOG,inspection_artifact=INSPECTION,wait_artifact=16636835979,http_async_artifact=16657603299,facade_copy_artifact=16658129824,prior_call_artifact=16658264352,coverage_credit=0,common=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"job-ubiservices-copy-constructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==7 and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","old165","inspection","closure","fde","dependencies","atomic","previous","allocation","strings","jobdep","mutex","leaf","calls","private","jobhelpers","copy","job","wait","typed","current170","current","http","http_async","facade","copy_inspection","facade_copy","prior_call","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
