#!/usr/bin/env python3
"""Original custom vector allocate-and-copy and raw-pointer uninitialized
copy iteration. Actual allocator, reference helper and loop execute.
Exact construct-target entry with synthetic normally returning byte
snapshot; no actual nontrivial construction, lifetime, or unwind claim."""
from allocation_final_families import *
import allocation_final_families as afn
import allocation_extension_families as ae
import allocation_growth_families as ag
import trivial_copy_forwarders as tc
from trivial_copy_forwarders import CATALOG,current_catalog
from vector_capacity_families import asm
GROUP="aa3171e65b9735ee16d60cf495a7e04f7231c8a6eda33bb002d77fb527572cf8"
SOURCE=0x800100
def load160(path):
    s=af.load_json(path/"catalog-summary.json",ag.SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==25463
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==ag.INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,prior,extra,rejected,old,previous,native):
    image,first,_,_,_,_,_,_,_=ag.derive(data,rank,prior,extra,old)
    image,second,_,raw,edges,slots,bindings,proof,_=ae.derive(data,rank,prior,extra,old)
    image,final,_,fr,fe,fs,fb,fp,_=afn.derive(data,rank,prior,extra,rejected,previous)
    assert fp==proof
    for a,b in ((raw,fr),(edges,fe),(slots,fs),(bindings,fb)):
        assert all(a[k]==v for k,v in b.items() if k in a)
        a.update(b)
    alloc={v:d for batch in (first,second,final) for v,d in batch.items() if d["vector"]}
    assert len(alloc)==110
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP];assert len(g["members"])==97
    desc={};rows={};excluded=[]
    def exact(va):
        sz={n for n,_ in symbols[va]};assert len(sz)==1;size=sz.pop()
        assert 4<=size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        return image.file_bytes(va,size)
    def body(r):
        va=r["va"];b=exact(va);assert len(b)==r["size"] and digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"] and not r["candidate_relocated_adrp_ldr_references"]
        return b
    def new(r):
        n=native[r["va"]];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
    def bind(r,b,off,rec,install=True):
        e,=[e for e in r["edges"] if e["offset"]==off];assert e["binding"]==rec and e["kind"]=="call" and rec==stubs[e["target"]] and rec["kind"]=="defined_plt"
        w,=struct.unpack_from("<I",b,off);va=r["va"];assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        if not install:return
        at=rec["branch_va"];raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];edges[va+off]=at
    def identity(v,rec,model):
        b=exact(v);assert rec["symbol"] in [a for _,a in symbols[v]] and native[v]["semantic_model"]==model
        assert asm(b,v)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("ldr","x0, [sp, #8]"),("add","sp, sp, #0x10"),("ret","")]
        if v in deps:assert b==body(deps[v])
        raw[v]=b;return b
    for r in g["members"]:
        new(r);va=r["va"];b=body(r)
        es={e["offset"]:e["binding"] for e in r["edges"]};assert set(es)=={36,48,68,84,92,96,112,116}
        lr=deps[es[68]["target_va"]];lv=lr["va"];lb=body(lr)
        if len(lb)!=164:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),loop=lv,loop_sha256=digest(lb),reason="normal_iterator_or_std_allocator_copy_path"));continue
        new(lr);av=es[36]["target_va"];assert av in alloc and native[av]["semantic_model"].endswith("::VectorAllocate")
        assert "::_M_allocate_and_copy<" in r["name"] and "__uninitialized_copy_a<" in lr["name"]
        ws=list(struct.unpack("<33I",b))
        for off in es:ws[off//4]&=0xfc000000;bind(r,b,off,es[off],off in (36,48,68))
        assert digest(struct.pack("<33I",*ws))==GROUP
        ar=es[48]["target_va"];ab=identity(ar,es[48],"NonOwningHelperModel::allocator_reference")
        ls={e["offset"]:e["binding"] for e in lr["edges"]};assert set(ls)=={44,60,116,124,128,144,148}
        adr,trait=ls[44],ls[60];adv=adr["target_va"];adb=identity(adv,adr,"NonOwningHelperModel::address_of")
        tv=trait["target_va"];tb=exact(tv)
        assert "__alloc_traits<" in native[tv]["name"] and ">::construct<" in native[tv]["name"] and trait["symbol"] in [a for _,a in symbols[tv]]
        if tv in deps:assert tb==body(deps[tv])
        stride=alloc[av]["stride"];ins=asm(lb,lv)
        expected=[("stp","x29, x30, [sp, #-0x50]!"),("mov","x29, sp"),("str","x19, [sp, #0x10]"),("str","x0, [x29, #0x38]"),("str","x1, [x29, #0x30]"),("str","x2, [x29, #0x28]"),("str","x3, [x29, #0x20]"),("ldr","x0, [x29, #0x28]"),("str","x0, [x29, #0x48]"),("b",f"#0x{lv+88:x}"),("ldr","x0, [x29, #0x48]"),("bl",f"#0x{adr['branch_va']:x}"),("mov","x1, x0"),("ldr","x0, [x29, #0x20]"),("ldr","x2, [x29, #0x38]"),("bl",f"#0x{trait['branch_va']:x}"),("ldr","x0, [x29, #0x38]"),ins[17],("str","x0, [x29, #0x38]"),("ldr","x0, [x29, #0x48]"),ins[20],("str","x0, [x29, #0x48]"),("ldr","x1, [x29, #0x38]"),("ldr","x0, [x29, #0x30]"),("cmp","x1, x0"),("b.ne",f"#0x{lv+40:x}"),("ldr","x0, [x29, #0x48]"),("b",f"#0x{lv+152:x}")]
        assert ins[:28]==expected and ins[-3:]==[("ldr","x19, [sp, #0x10]"),("ldp","x29, x30, [sp], #0x50"),("ret","")]
        assert ins[17]==ins[20] and ins[17][0]=="add" and ins[17][1].startswith("x0, x0, #") and int(ins[17][1].split("#")[1],0)==stride
        for off,rec in ls.items():bind(lr,lb,off,rec,off in (44,60))
        raw[va]=b;raw[lv]=lb;raw[tv]=tb;rows[va]=r;rows[lv]=lr
        common=dict(alloc[av],allocation=av,loop=lv,allocator_ref=ar,allocator_ref_sha256=digest(ab),address_of=adv,address_of_sha256=digest(adb),construct=trait,construct_sha256=digest(tb),construct_size=len(tb),loop_sha256=digest(lb),allocation_binding=es[36],reference_binding=es[48],loop_binding=es[68],address_binding=adr,root_dead_calls=[84,92,96,112,116],loop_dead_calls=[116,124,128,144,148])
        assert va not in desc and lv not in desc
        desc[va]=dict(common,full=True,additional_bodies=[av,ar,lv,adv,*alloc[av]["additional_bodies"]])
        desc[lv]=dict(common,full=False,additional_bodies=[adv])
    assert len(desc)==96 and len(excluded)==49
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=0;mode=seed//2;alloc=True;full=d["full"]
    stride=d["stride"];vector=d["vector"]
    count=(0,1,1,2,3,4,2,4)[mode];used=(0,0,1,0,2,4,1,3)[mode]
    wide=(count*stride)&MASK;size=wide&0xffffffff
    align=4;category=0x40c00000;typ=0;total=24+align+size
    success=full and mode>=2;active=full and count!=0;reentrant=mode in (4,6)
    assert size<=4096 and used<=count
    payload_len=max(256,size+64)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(payload_len));handle=bytearray((seed+i*19)&255 for i in range(16))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if not alloc and active:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
    inputptr=ptr if not alloc and active else 0;put(handle,0,inputptr)
    source=bytes((seed*29+i*13)&255 for i in range(4*stride));dest=(ptr if success or not full else 0)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle),SOURCE:source}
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
    target=d["construct"]["target_va"]
    assert not used or dest
    for i in range(used):
        x=dest+i*stride;y=SOURCE+i*stride
        event(6,HANDLE,x,y,bias+target);expected[HEAP][x-HEAP:x-HEAP+stride]=source[i*stride:(i+1)*stride]
    args=[HANDLE,count,SOURCE,SOURCE+used*stride] if full else [SOURCE,SOURCE+used*stride,dest,HANDLE]
    allocator_args=[HANDLE,count]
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
    assert target not in code;mem(bias+target,raw[target][:4]);code[target]=struct.unpack_from("<I",raw[target])[0];owner[target]=target
    resume=[None];boundary_hits=[];copy_reads=set();copy_writes=set()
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
                branch_target=prev+4*lift.sign_value(pw&0x3ffffff,26)
                if pc!=branch_target or (pw&0x80000000 and edges.get(prev)!=branch_target):return fail(("direct_edge",hex(prev),hex(pc)))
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
        if pc==target:
            rec=d["construct"];i=len(actual_events)
            if i>=len(events) or events[i][0]!=6:return fail(("unexpected_construct_boundary",pc))
            ev=events[i];lr=bias+d["loop"]+64
            if [uc.reg_read(regs[j]) for j in range(3)]!=list(ev[1:4]) or uc.reg_read(regs[30])!=lr or links[-1]!=lr or trace[-4:]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("construct_identity",pc))
            _,_,x,y,_=ev
            if not (SOURCE<=y<=SOURCE+len(source)-stride and HEAP<=x<=HEAP+payload_len-stride):return fail(("copy_bounds",pc))
            copy_reads.update(span(y,stride));copy_writes.update(span(x,stride));uc.mem_write(x,bytes(uc.mem_read(y,stride)))
            actual_events.append(ev);boundary_hits.append(pc)
            for j in range(19):uc.reg_write(regs[j],0x5a000000+seed*32+j)
            resume[0]=links.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if full and pc==d["allocation"] and [uc.reg_read(regs[i]) for i in range(2)]!=allocator_args:return fail(("allocation_forward",pc))
        if full and pc==d["allocator_ref"] and uc.reg_read(regs[0])!=HANDLE:return fail(("allocator_reference",pc))
        if pc==d["loop"] and [uc.reg_read(regs[i]) for i in range(4)]!=[SOURCE,SOURCE+used*stride,dest,HANDLE]:return fail(("copy_arguments",pc))
        if pc==d["address_of"]:
            i=len(boundary_hits)
            if i>=used or uc.reg_read(regs[0])!=dest+i*stride:return fail(("element_order",pc))
        if vector and pc==d["trait_va"]:
            if [uc.reg_read(regs[i]) for i in range(2)]!=allocator_args:return fail(("trait_forward",hex(pc),seed))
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
    at=bias+va
    for _ in range(used+1):
        resume[0]=None;u.emu_start(at,STOP,count=8192)
        assert not bad,(hex(va),seed,bad,trace[-8:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and len(boundary_hits)==used
    assert not bad,(hex(va),seed,bad,trace[-8:])
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and code[last[0]]==0xd65f03c0 and links==[STOP]
    assert all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr,(hex(va),seed,"reads",sorted(rd-reads),"writes",sorted(wr-writes))
    assert actual_events==events
    assert copy_reads==span(SOURCE,used*stride) and copy_writes==span(dest,used*stride)
    assert trace.count(d["loop"])==1 and trace.count(d["address_of"])==used
    assert trace.count(d["allocation"])==trace.count(d["allocator_ref"])==int(full)
    assert not set(trace)&{va+off for off in d["root_dead_calls"]} if full else True
    assert not set(trace)&{d["loop"]+off for off in d["loop_dead_calls"]}
    enters=int(full and count!=0)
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
    result=(ptr if success else 0) if full else dest+used*stride
    assert u.reg_read(regs[0])==result
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),count,stride,int(vector),payload_len,int(full),used,dest,bias+target,len(source),*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,count=count,stride=stride,vector=vector,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),boundary_hits=boundary_hits,copy_reads=sorted(copy_reads),copy_writes=sorted(copy_writes),events=actual_events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)
    extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    rejected=af.load_json(a.rejected/"allocation-extension-families-evidence.json",afn.REJECT_SHA)
    native=current_catalog(a.catalog);old=load160(a.old);previous=tc.cp.load_catalog(a.baseline)
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,rejected,old,previous,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"allocate-copy-pointer-families-fixtures.txt").open("w") as f:
        f.write("gt403-allocate-copy-pointer-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="AllocateCopyPointerFamiliesModel::"+("AllocateAndCopy" if d["full"] else "CopyRange"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,global_proof=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="bounded initialized custom vector allocation and raw pointer iteration; actual original allocator, reference, address-of, loop closure; successful or empty failed allocation; explicit normally returning synthetic snapshot at exact trait construct entry; no real nontrivial construction, heap, or unwind")
    (a.out/"allocate-copy-pointer-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==96 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old","baseline","inspection","closure","fde","rejected","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
