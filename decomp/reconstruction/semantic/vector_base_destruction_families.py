#!/usr/bin/env python3
"""Original custom vector base destruction and its entire verified deallocation
closure. Initialized null or live bounded allocation headers, exact logical
capacity calculation, synthetic successful free/lock only."""
from allocator_families import *
import allocator_families as af
import vector_deallocation_families as vf
from copy_loop_families import load_catalog,CATALOG
from vector_capacity_families import asm,constant
SKELETON="3c98f56784"
def stride_of(b,va):
    code=asm(b,va)
    prefix=[("stp","x29, x30, [sp, #-0x20]!"),("mov","x29, sp"),("str","x0, [x29, #0x18]"),("ldr","x0, [x29, #0x18]")]
    assert code[:4]==prefix and code[-3][0]=="bl" and code[-2:]==[("ldp","x29, x30, [sp], #0x20"),("ret","")]
    if code[4]==("ldr","x1, [x0]"):
        assert code[5:11]==[("ldr","x0, [x29, #0x18]"),("ldr","x0, [x0, #0x10]"),("mov","x2, x0"),("ldr","x0, [x29, #0x18]"),("ldr","x0, [x0]"),("sub","x0, x2, x0")]
        assert code[-5:-3]==[("mov","x2, x0"),("ldr","x0, [x29, #0x18]")]
        mid=code[11:-5]
        if not mid:return 1
        assert len(mid)==1 and mid[0][0]=="asr" and mid[0][1].startswith("x0, x0, #")
        return 1<<int(mid[0][1].split("#")[1],0)
    assert code[4:11]==[("ldr","x2, [x0]"),("ldr","x0, [x29, #0x18]"),("ldr","x0, [x0, #0x10]"),("mov","x1, x0"),("ldr","x0, [x29, #0x18]"),("ldr","x0, [x0]"),("sub","x0, x1, x0")]
    assert code[-7:-3]==[("mov","x3, x0"),("ldr","x0, [x29, #0x18]"),("mov","x1, x2"),("mov","x2, x3")]
    mid=code[11:-7];assert mid[0][0]=="asr" and mid[0][1].startswith("x1, x0, #") and mid[-1]==("mul","x0, x1, x0")
    sh=int(mid[0][1].split("#")[1],0);inv=constant(mid[1:-1]);assert inv&1
    stride=pow(inv,-1,1<<64)<<sh;assert 1<=stride<=4096
    return stride
def derive(data,rank,prior,extra,native):
    image,base_desc,base_rows,raw,edges,slots,bindings,proof,_=vf.derive(data,rank,prior,extra)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    g,=[g for g in rank["groups"] if g["skeleton_sha256"].startswith(SKELETON)];assert g["count"]==len(g["members"])==115
    desc={};rows={};excluded=[]
    for parent in g["members"]:
        rec=next(e["binding"] for e in parent["edges"] if e["offset"]==60);va=rec["target_va"];r=deps[va];n=native[va]
        assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"] and "::~_Vector_base()" in r["name"]
        size=r["size"];assert {s for s,_ in symbols[va]}=={size} and sorted(a for _,a in symbols[va])==r["aliases"] and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==r["body_sha256"]
        if len(r["edges"])!=1:
            assert "std::allocator<" in r["name"]
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason="std_allocator_different_deallocation_closure"));continue
        e,=r["edges"];off=e["offset"];rec=e["binding"];assert off==size-12 and rec==stubs[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"] in base_desc
        dv=rec["target_va"];assert native[dv]["semantic_model"] and base_desc[dv]["kind"]==1
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        stride=stride_of(b,va);assert 1<=stride<=4096
        at=rec["branch_va"];raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==dv
        slots[rec["slot_va"]]=dv;edges[va+off]=at
        bd=base_desc[dv];assert len(bd["additional_bodies"])==2 and va not in desc
        raw[va]=b;rows[va]=r;desc[va]=dict(kind=1,stride=stride,source_address=bd["source_address"],vector_deallocate=dv,additional_bodies=[dv,*bd["additional_bodies"]],binding=rec,body_asm=asm(b,va),trait=bd["trait"],child=bd["child"])
    assert len(desc)==112 and len(excluded)==3
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=1;mode=seed//2;alloc=False
    stride=d["stride"];capacity=(0,0,1,2,3,1,2,4)[mode];used=capacity if mode%2 else capacity//2
    size=capacity*stride;assert size<=4096
    align=4;category=0x40c00000;typ=0;wide=size;total=24+align+size
    success=False;active=capacity!=0;reentrant=mode in (4,6)
    payload_len=max(256,size+64)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(payload_len));handle=bytearray((seed+i*19)&255 for i in range(24))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if not alloc and active:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
    inputptr=ptr if active else 0;put(handle,0,inputptr);put(handle,8,inputptr+used*stride);put(handle,16,inputptr+capacity*stride)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=span(HANDLE,8)|span(HANDLE+16,8);wr=set();events=[]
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
    args=[HANDLE];forward=[HANDLE,inputptr,capacity]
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
        if pc in d.get("additional_bodies",[]):
            if [uc.reg_read(regs[i]) for i in range(3)]!=forward:return fail(("vector_base_forward",hex(pc),seed))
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
    assert len(d["additional_bodies"])==3 and trace.count(d["vector_deallocate"])==1
    assert all(trace.count(p)==int(active) for p in d["additional_bodies"][1:])
    assert trace.count(REF)==trace.count(F)==int(active)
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
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),stride,capacity,used,payload_len,*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA);prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA);extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    native=load_catalog(a.catalog)
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-base-destruction-families-fixtures.txt").open("w") as f:
        f.write("gt403-vector-base-destruction-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="VectorBaseDestructionFamiliesModel::Destroy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,global_proof=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="initialized custom vector base; exact capacity count from logical pointer interval; null or live valid header; entire original allocator accounting closure; successful synthetic lock and free; no actual heap, unwind, element destruction, insertion or erase")
    (a.out/"vector-base-destruction-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==112 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
