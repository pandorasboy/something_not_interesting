#!/usr/bin/env python3
"""Original custom vector destructor and element iteration with explicit
normally returning, nonmutating allocator-traits destroy boundaries.
Original allocator-reference, address-of, base and deallocation execute.
No element lifetime, trait target-body, or unwind equivalence."""
from vector_base_destruction_families import *
import vector_base_destruction_families as vb
CATALOG=16618996117
INVENTORY_SHA="4997ceb68e0afd83c35f521d700557274bb2b4c9b1d40ce2875a6aaede6ebf03"
SUMMARY_SHA="5d0382812a8be5472234833a6c1c8bdad17e2b97c2e942eda4ed8120206e2614"
SKELETON="3c98f56784bc98d69e1faf7910d6d98c1033ee6dc210f8514a6190f7fab6ebc0"
def current_catalog(path):
    s=af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==lift.SHA and s["unique_modeled_dynamic_starts"]==26565
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
def derive(data,rank,prior,extra,old,native):
    image,bd,br,raw,edges,slots,bindings,proof,_=vb.derive(data,rank,prior,extra,old)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==SKELETON]
    assert g["count"]==len(g["members"])==115
    desc={};rows={};excluded=[]
    def exact(va):
        sz={n for n,_ in symbols[va]};assert len(sz)==1;size=sz.pop()
        assert 4<=size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        return image.file_bytes(va,size)
    def body(r):
        va=r["va"];b=exact(va)
        assert len(b)==r["size"] and digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"] and not r["candidate_relocated_adrp_ldr_references"]
        return b
    def new(r):
        n=native[r["va"]];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
    def bind(r,b,off,rec):
        e,=[e for e in r["edges"] if e["offset"]==off];assert e["binding"]==rec and e["kind"]=="call" and rec==stubs[e["target"]] and rec["kind"]=="defined_plt"
        w,=struct.unpack_from("<I",b,off);va=r["va"];assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        at=rec["branch_va"];raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];edges[va+off]=at
    def identity(r,b):
        assert len(b)==20 and asm(b,r["va"])==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("ldr","x0, [sp, #8]"),("add","sp, sp, #0x10"),("ret","")]
        assert not r["edges"] and native[r["va"]]["semantic_model"]
    for r in g["members"]:
        new(r);va=r["va"];b=body(r)
        es={e["offset"]:e["binding"] for e in r["edges"]};assert set(es)=={36,52,60,76,84} and es[60]==es[76]
        base=es[60]["target_va"]
        if base not in bd:
            assert "std::allocator<" in r["name"]
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason="std_allocator_base_not_in_custom_closure"));continue
        assert native[base]["semantic_model"]=="VectorBaseDestructionFamiliesModel::Destroy"
        ws=list(struct.unpack("<25I",b))
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<25I",*ws))==SKELETON
        stride=bd[base]["stride"]
        ar=deps[es[36]["target_va"]];ab=body(ar);identity(ar,ab)
        lr=deps[es[52]["target_va"]];lv=lr["va"];lb=body(lr)
        already=bool(native[lv]["machine_lift"] or native[lv]["semantic_model"])
        assert native[lv]["defined_symbol"]=="1" and native[lv]["name"]==lr["name"]
        if not already:new(lr)
        assert len(lb)==80 and set(e["offset"] for e in lr["edges"])=={28,40}
        adr,trait=[e["binding"] for e in lr["edges"]]
        adv=adr["target_va"];adb=exact(adv)
        # 56 address-of leaves lie outside the pinned inspection's bounded
        # direct-dependency list. Re-derive extent, symbol and full leaf body.
        assert adr["symbol"] in [a for _,a in symbols[adv]] and native[adv]["semantic_model"]=="NonOwningHelperModel::address_of"
        ad=deps.get(adv,dict(va=adv,edges=[]))
        if adv in deps:assert adb==body(ad)
        identity(ad,adb)
        tv=trait["target_va"];tb=exact(tv)
        assert "__alloc_traits<" in native[tv]["name"] and ">::destroy(" in native[tv]["name"]
        assert trait["symbol"] in [a for _,a in symbols[tv]]
        ins=asm(lb,lv)
        expected=[("stp","x29, x30, [sp, #-0x30]!"),("mov","x29, sp"),("str","x0, [x29, #0x28]"),("str","x1, [x29, #0x20]"),("str","x2, [x29, #0x18]"),("b",f"#0x{lv+56:x}"),("ldr","x0, [x29, #0x28]"),ins[7],("mov","x1, x0"),("ldr","x0, [x29, #0x18]"),ins[10],("ldr","x0, [x29, #0x28]"),ins[12],("str","x0, [x29, #0x28]"),("ldr","x1, [x29, #0x28]"),("ldr","x0, [x29, #0x20]"),("cmp","x1, x0"),("b.ne",f"#0x{lv+24:x}"),("ldp","x29, x30, [sp], #0x30"),("ret","")]
        assert ins==expected and ins[7][0]==ins[10][0]=="bl" and ins[12][0]=="add"
        p=ins[12][1].split(", ");assert p[:2]==["x0","x0"] and int(p[2][1:],0)==stride
        for off in (36,52,60):bind(r,b,off,es[off])
        bind(lr,lb,28,adr);bind(lr,lb,40,trait)
        raw[va]=b;raw[lv]=lb;raw[ar["va"]]=ab;raw[ad["va"]]=adb;raw[tv]=tb
        common=dict(bd[base],base=base,loop=lv,allocator_ref=ar["va"],address_of=ad["va"],address_of_sha256=digest(adb),trait_boundary=trait,trait_body_sha256=digest(tb),trait_body_size=len(tb),loop_sha256=digest(lb),loop_stride=stride,root_binding=es[52],allocator_binding=es[36],address_binding=adr,base_binding=es[60])
        assert va not in desc and lv not in desc
        rows[va]=r;rows[lv]=lr
        desc[va]=dict(common,full=True,additional_bodies=[base,*bd[base]["additional_bodies"],lv,ar["va"],ad["va"]])
        if not already:desc[lv]=dict(common,full=False,additional_bodies=[ad["va"]])
        else:excluded.append(dict(va=lv,name=lr["name"],body_sha256=digest(lb),reason="already_machine_modeled_dependency"))
    assert len(desc)==211 and len(excluded)==16
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=1;mode=seed//2;alloc=False;full=d["full"]
    stride=d["stride"];capacity=(0,0,1,2,3,1,2,4)[mode];used=capacity if mode%2 else capacity//2
    size=capacity*stride;assert size<=4096
    align=4;category=0x40c00000;typ=0;wide=size;total=24+align+size
    success=False;live=capacity!=0;active=full and live;reentrant=mode in (4,6)
    payload_len=max(256,size+64)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(payload_len));handle=bytearray((seed+i*19)&255 for i in range(24))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if live:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
    inputptr=ptr if live else 0;put(handle,0,inputptr);put(handle,8,inputptr+used*stride);put(handle,16,inputptr+capacity*stride)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle)}
    expected={p:bytearray(b) for p,b in regions.items()};rd=(span(HANDLE,24) if full else set());wr=set();events=[]
    def event(id,x,y=0,z=0,r=0):events.append((id,x,y,z,r))
    target=d["trait_boundary"]["target_va"]
    for i in range(used):event(6,HANDLE,inputptr+i*stride,bias+target,0)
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
    args=[HANDLE] if full else [inputptr,inputptr+used*stride,HANDLE];forward=[HANDLE,inputptr,capacity]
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
    resume=[None];boundary_hits=[]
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
            rec=d["trait_boundary"];i=len(actual_events)
            if i>=len(events) or events[i][0]!=6:return fail(("unexpected_destroy_boundary",pc))
            ev=events[i];lr=bias+d["loop"]+44
            if (uc.reg_read(regs[0]),uc.reg_read(regs[1]))!=(ev[1],ev[2]) or uc.reg_read(regs[30])!=lr or links[-1]!=lr or trace[-4:]!=list(range(rec["branch_va"],rec["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+rec["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("destroy_boundary_identity",pc))
            actual_events.append(ev);boundary_hits.append(pc)
            # Stop before the real trait target's first instruction.
            for j in range(19):uc.reg_write(regs[j],0x5a000000+seed*32+j)
            uc.reg_write(regs[0],0);resume[0]=links.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if full and pc==d["base"] and uc.reg_read(regs[0])!=HANDLE:return fail(("base_receiver",pc))
        if full and pc==d["loop"] and [uc.reg_read(regs[i]) for i in range(3)]!=[inputptr,inputptr+used*stride,HANDLE]:return fail(("loop_arguments",pc))
        if full and pc==d["allocator_ref"] and uc.reg_read(regs[0])!=HANDLE:return fail(("allocator_reference",pc))
        if pc==d["address_of"]:
            i=len(actual_events)
            if i>=used or uc.reg_read(regs[0])!=inputptr+i*stride:return fail(("element_order",pc))
        if full and pc in (d["vector_deallocate"],d["trait"]["target_va"],d["child"]["target_va"]):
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
    assert trace.count(d["loop"])==1 and trace.count(d["address_of"])==used
    assert trace.count(d["base"])==trace.count(d["allocator_ref"])==trace.count(d["vector_deallocate"])==int(full)
    assert trace.count(d["trait"]["target_va"])==trace.count(d["child"]["target_va"])==trace.count(REF)==trace.count(F)==int(active)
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
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),stride,capacity,used,payload_len,int(full),bias+target,*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),boundary_hits=boundary_hits,events=actual_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA);prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA);extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    native=current_catalog(a.catalog);old=vb.load_catalog(a.baseline)
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,old,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"vector-element-destruction-families-fixtures.txt").open("w") as f:
        f.write("gt403-vector-element-destruction-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="VectorElementDestructionFamiliesModel::"+("DestroyVector" if d["full"] else "DestroyRange"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,global_proof=proof,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="bounded initialized custom vector interval; exact original iteration, address-of, allocator reference and optional original base/deallocation closure; normally returning nonmutating synthetic element destruction target boundary; no element lifetime, real heap, or unwind")
    (a.out/"vector-element-destruction-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==211 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","baseline","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
