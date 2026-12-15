#!/usr/bin/env python3
"""AvatarRenderObject update: actual base, vector length, character-offset
virtual wrapper/default, and transformed flag predicate. Conditional exact
concrete RidingBull/CloudyHorse offset-return boundary for base nonzero cases;
exact concrete SwitchOffClothingParticles tail boundary for derived cases.
No claim of the intercepted bodies, actual particle mutation or arbitrary types."""
import argparse,csv,json,pathlib,struct,math,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16860186087
PARENT_SHA="2b27312df4373953c1ca07b7c5ef9ee48e6c24aa984f21091cc5d8e591a0c836"
PARENT_SUMMARY="53f55977e5921a31fa88ff904fc5005211baae1e7ca53ff95395a7c72789d032"
INSPECTION=16861410474
INS_SHA="5e1561a67e14d6eba6c8dd4f9459965395343a43464095dcc6706316136fda6d"
GROUP="2d2b9b756a9b619edcd05c229071811ae0d5e0dbb687b1cc6da118a19d19a934"
BASE=0xfcfaf8;LENGTH=0xa01494;TRANS=0xdedb3c;GET=0xfd04d8;DEFAULT=0xfd04f4
HORSES=(0x1015fa8,0x101b674)
ROOTS=(BASE,0x107c730,0x1113c88,0x114fc9c,0x118ddd4,0x118e210,0x119d7e4,0x11a3fac,0x11aa4e0,0x11b40d4,0x11c938c,0x11ccd78,0x11d09c0)
OBJ=0x710100;DATA=0x800100;TLS=0x900100;MASK=(1<<64)-1;CASES=32
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==115 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==3680
    assert summary["verified_union_count"]==30663 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED and set(ROOTS)<=defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"avatar-update-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and len(ins["roots"])==18
    saved={r["root"]:r for r in ins["roots"]}
    group=proof.groups[GROUP];assert {r["va"] for r in group["members"]}==set(ROOTS[1:])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    bodies={};bindings={};calls={};tables={}
    def exact(v,rr=None):
        n,={x for x,_ in symbols[v]};assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=1024 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);row=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(b),words=words(b))
        if rr:
            assert all(row[k]==rr[k] for k in ("size","name","aliases","body_sha256"))
            if "asm" in rr and isinstance(rr["asm"][0],list):assert [[x.mnemonic,x.op_str] for x in dis.disasm(b,v)]==rr["asm"]
        return row,b
    def binding(rr,b,off,active):
        e,=[e for e in rr["edges"] if e["offset"]==off];rec=e["binding"];w,=struct.unpack_from("<I",b,off)
        assert w&0x7c000000==0x14000000 and rr["va"]+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and mc.STUBS[rec["branch_va"]]==rec and words(image.file_bytes(rec["branch_va"],16))==rec["words"]
        if active:
            assert rec["kind"]=="defined_plt" and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            bindings[rec["branch_va"]]=rec;calls[rr["va"]+off]=rec["branch_va"]
        return rec
    for v in (BASE,LENGTH,TRANS):
        rr=proof.deps[v];row,b=exact(v,rr);assert proof.exact(rr)==b
        assert [(x.address-v,x.mnemonic,x.op_str) for x in dis.disasm(b,v)]==[(x["offset"],x["mnemonic"],x["operands"]) for x in rr["asm"]]
        bodies[v]=row
        if v==BASE:
            assert [e["offset"] for e in rr["edges"]]==[88,152] and rr["indirect_sites"]==[56]
            assert binding(rr,b,88,True)["target_va"]==LENGTH and binding(rr,b,152,False)["symbol"]=="__stack_chk_fail"
        elif v==LENGTH:
            assert v in base and binding(rr,b,36,False)["symbol"]=="sqrtf"
        else:assert v in base and not rr["edges"]
    for rr in group["members"]:
        v=rr["va"];proof.new(rr);row,b=exact(v,rr);assert proof.exact(rr)==b and len(b)==72 and rr["indirect_sites"]==[56]
        assert [e["offset"] for e in rr["edges"]]==[16,24] and binding(rr,b,16,True)["target_va"]==BASE and binding(rr,b,24,True)["target_va"]==TRANS
        ws=list(struct.unpack("<18I",b))
        for off in (16,24):ws[off//4]&=0xfc000000
        assert digest(struct.pack("<18I",*ws))==GROUP
        bodies[v]=row
    for v in (*ROOTS,*HORSES):
        rr=saved[v];owner=current[v]["name"].rsplit("::",1)[0];t=proof.tables[owner]
        assert rr["owner"]==owner and rr["table"]==t["vtable_symbol"] and rr["table_va"]==t["vtable_va"] and rr["point"]==t["address_point"] and rr["zero_offset"]
        assert t["rtti_evidence"]!="null_rtti" and image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8) and t["address_point"]==t["vtable_va"]+16
        rt="_ZTI"+t["vtable_symbol"][4:];path=proof.path(rt,"_ZTI18AvatarRenderObject");assert path and path==rr["path"]
        slots={}
        for s in rr["slots"]:
            off=s["offset"];slot=t["address_point"]+off;target,kind=image.defined_function(rb.relocation(image,slot),set(symbols))
            assert (slot,target,kind)==(s["slot"],s["target"],s["relocation_kind"]) and target in defined
            row,b=exact(target,s);slots[off]=dict(slot=slot,target=target,relocation_kind=kind,body=row)
            if off in (0x178,0x180) and target in (GET,DEFAULT):bodies[target]=row
        assert set(slots)=={0x108,0x140,0x178,0x180} and slots[0x108]["target"]==(BASE if v in HORSES else v) and slots[0x178]["target"]==GET and slots[0x180]["target"]==(v if v in HORSES else DEFAULT)
        if v in ROOTS[1:]:assert slots[0x140]["body"]["name"]==owner+"::SwitchOffClothingParticles(AvatarRenderData*)"
        if v in HORSES:assert slots[0x180]["body"]["name"]==owner+"::GetCharacterOffsetSpecified(AvatarRenderData*) const"
        tables[v]=dict(owner=owner,point=t["address_point"],path=path,slots=slots)
    assert GET in base and DEFAULT in base
    assert [x["words"] for x in (bodies[GET],bodies[DEFAULT])]==[["f9400c01","b4000081","f9400009","f940c122","d61f0040","f900011f","d65f03c0"],["f900011f","d65f03c0"]]
    return dict(bodies=bodies,bindings=bindings,calls=calls,tables=tables)
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def f32(x):return struct.unpack("<f",struct.pack("<f",x))[0]
def fl(x):return struct.unpack("<f",struct.pack("<I",x))[0]
def fixture(v,seed,d):
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    # Only the base is exercised on additional real concrete horse types.
    tablekey=(BASE if mode<4 else HORSES[(mode//2)%2]) if v==BASE else v
    t=d["tables"][tablekey];slotspec=t["slots"]
    live=v!=BASE or mode not in (0,1)
    ptr=DATA if live else 0
    vec=(0.0,0.0)
    if tablekey in HORSES and mode%4!=0:vec=(0.0,-4.0 if tablekey==HORSES[0] else -7.0)
    scale=[(1.0,1.0),(-2.0,0.0),(0.5,-0.5),(-0.0,2.0),(3.0,1.5),(1.0,-2.0),(-1.0,0.25),(2.0,-0.0)][mode%8]
    accum=(f32(mode-4.25),f32(8.5-mode))
    flags=[(0,0),(0,0x40),(0x80000,0),(0,0x400),(0,0x800),(0,0x40000),(0,0x80000),(0,0x100000),(0,0x800000),(0,0x200000),(1,1),(0,0x2000000),(0x80000,0x40),(0,0x200),(0x40000,0),(0xffffffff,0xffffffff)][mode]
    transformed=bool(flags[1]&0xbc0c40 or flags[0]&0x80000)
    # Mask above is independently cross-checked by C++ and exact original predicate.
    transformed=bool(flags[1]&(0x9c0c00|0x40|0x200000) or flags[0]&0x80000)
    obj=bytearray((seed*19+j*7)&255 for j in range(128));data=bytearray((seed*11+j*13)&255 for j in range(0x2300))
    struct.pack_into("<Q",obj,0,bias+t["point"]);struct.pack_into("<Q",obj,24,ptr)
    struct.pack_into("<II",data,0x1c40,*flags);struct.pack_into("<ff",data,0x223c,*scale);struct.pack_into("<ff",data,0x1c68,*accum)
    expected=bytearray(data);product=tuple(f32(a*b) for a,b in zip(vec,scale));length=f32(math.sqrt(f32(f32(product[0]*product[0])+f32(product[1]*product[1]))))
    if live and length>0:struct.pack_into("<ff",expected,0x1c68,*(f32(a+b) for a,b in zip(product,accum)))
    rd=span(OBJ+24,8);wr=set();planned=[]
    if live:
        rd|=span(OBJ,8)|span(DATA+0x223c,8)
        if length>0:rd|=span(DATA+0x1c68,8);wr|=span(DATA+0x1c68,8)
        if tablekey in HORSES:planned.append([0,bias+tablekey,OBJ,DATA,bits(vec[0]),bits(vec[1])])
    if v!=BASE:
        rd|=span(DATA+0x1c44,4)
        if not flags[1]&0x40:rd|=span(DATA+0x1c40,4)
        if transformed:planned.append([1,bias+slotspec[0x140]["target"],OBJ,DATA,0,0])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls={};trace=[];events=[];reads=set();writes=set();slot_reads=set();tls_reads=set();stack_writes=set();returns=[STOP];last=[None];bad=[];resume=[None]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for x in dis.disasm(raw,v):
            assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=v
    for q in ({v,BASE,LENGTH,GET,DEFAULT}|({TRANS} if v!=BASE else set())):body(q,d["bodies"][q]["words"])
    for site,branch in d["calls"].items():
        if site not in code:continue
        rec=d["bindings"][branch]
        if branch not in bindings:body(branch,rec["words"])
        bindings[branch]=rec;calls[site]=branch;slots[rec["slot_va"]]=rec["target_va"]
    for off in (0x178,0x180,0x140):
        s=slotspec[off];slots[s["slot"]]=s["target"]
    targets={}
    if tablekey in HORSES:targets[tablekey]=0
    if v!=BASE:targets[slotspec[0x140]["target"]]=1
    for q in targets:
        row=next(s["body"] for s in slotspec.values() if s["target"]==q)
        body(q,row["words"][:1])
    for p,q in slots.items():mem(bias+p,struct.pack("<Q",bias+q))
    regions={OBJ:bytes(obj),DATA:bytes(data)}
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6");guard=0x1234fedcba987600^seed;mem(TLS+0x28,struct.pack("<Q",guard));u.reg_write(ac.UC_ARM64_REG_TPIDR_EL0,TLS)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)};qsaved={i:0x123456789abcdef0+seed+i for i in range(8,16)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=span(TLS+0x28,8):tls_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        else:return fail(("unexpected_access",k,at,size,hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias)))
    def step(uc,at,size,_):
        pc=at-bias
        try:
            assert size==4 and (pc in code or at==STOP)
            if last[0] is not None:
                prev=last[0];op,args=code[prev]
                if op in ("b","bl"):
                    assert pc==int(args[1:],0)
                    if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
                    if op=="bl":returns.append(bias+prev+4)
                elif op=="ret":assert returns and at==returns.pop()
                elif op=="br":
                    if owners[prev] in bindings:
                        rec=bindings[owners[prev]];assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
                    elif prev==GET+16:assert pc==slotspec[0x180]["target"] and uc.reg_read(regs[2])==at
                    else:assert v!=BASE and prev==v+56 and pc==slotspec[0x140]["target"] and uc.reg_read(regs[2])==at
                elif op=="blr":
                    assert prev==BASE+56 and pc==GET and uc.reg_read(regs[9])==at;returns.append(bias+prev+4)
                elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
                    assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
                else:assert pc==prev+4 and owners.get(pc)==owners[prev]
            if at==STOP:u.emu_stop();return
            assert pc not in (BASE+152,LENGTH+36)
            trace.append(pc)
            if pc==GET:
                assert uc.reg_read(regs[0])==OBJ and uc.reg_read(regs[8])==uc.reg_read(ac.UC_ARM64_REG_SP)+8 and uc.reg_read(regs[30])==bias+BASE+60
            if pc==LENGTH:
                x=uc.reg_read(regs[0]);assert x==uc.reg_read(ac.UC_ARM64_REG_SP)+16 and span(x,8)<=stack_writes
                assert bytes(uc.mem_read(x,8))==struct.pack("<ff",*product)
            if pc in targets:
                k=targets[pc];lr=returns[-1];assert uc.reg_read(regs[30])==lr and uc.reg_read(regs[0])==OBJ and uc.reg_read(regs[1])==DATA
                if k==0:
                    assert trace[-2]==GET+16 and lr==bias+BASE+60
                    x=uc.reg_read(regs[8]);assert x==uc.reg_read(ac.UC_ARM64_REG_SP)+8 and STACK<=x<x+8<=SP
                    uc.mem_write(x,struct.pack("<ff",*vec));stack_writes.update(span(x,8));ev=[0,at,OBJ,DATA,bits(vec[0]),bits(vec[1])]
                else:
                    assert trace[-2]==v+56 and lr==STOP and uc.reg_read(ac.UC_ARM64_REG_SP)==SP
                    assert bytes(uc.mem_read(DATA,len(data)))==expected
                    ev=[1,at,OBJ,DATA,0,0]
                assert ev==planned[len(events)];events.append(ev)
                for j in range(19):uc.reg_write(regs[j],0x6a000000+seed*32+j)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            last[0]=pc
        except (AssertionError,ValueError,KeyError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    nxt=bias+v
    for _ in range(len(planned)+1):
        resume[0]=None;u.emu_start(nxt,STOP+4,count=2048)
        assert not bad,(hex(v),seed,bad,trace[-10:])
        if resume[0] is None:break
        nxt=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and events==planned
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[j])==x for j,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&MASK)==x for j,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0 and u.reg_read(ac.UC_ARM64_REG_FPSR)&~0x10==0
    assert reads==rd and writes==wr and tls_reads==span(TLS+0x28,8),(sorted(reads^rd),sorted(writes^wr))
    want_slots=set()
    if v!=BASE:
        for site in (v+16,v+24):want_slots|=span(bias+bindings[calls[site]]["slot_va"],8)
    if live:want_slots|=span(bias+slotspec[0x178]["slot"],8)|span(bias+slotspec[0x180]["slot"],8)|span(bias+bindings[calls[BASE+88]]["slot_va"],8)
    if v!=BASE and transformed:want_slots|=span(bias+slotspec[0x140]["slot"],8)
    assert slot_reads==want_slots
    assert trace.count(BASE)==1 and trace.count(GET)==trace.count(LENGTH)==int(live) and trace.count(TRANS)==int(v!=BASE) and trace.count(BASE+116)==int(live and length>0)
    assert bytes(u.mem_read(OBJ,len(obj)))==obj and bytes(u.mem_read(DATA,len(data)))==expected
    for p,b in regions.items():assert bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16
    assert all(bytes(u.mem_read(bias+p,8))==struct.pack("<Q",bias+q) for p,q in slots.items())
    inp=[v,seed,tablekey,ptr,*flags,*map(bits,vec),*map(bits,scale),*map(bits,accum),bias+slotspec[0x180]["target"],bias+slotspec[0x140]["target"]]
    result=[*struct.unpack("<II",u.mem_read(DATA+0x1c68,8)),len(events),*[x for e in events for x in e]]
    return dict(va=v,seed=seed,inputs=inp,result=result,events=events,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),tls_reads=sorted(tls_reads),fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR))
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"avatar_update_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"avatar_update_fixtures.txt").open("w") as f:
        f.write("gt403-avatar-update-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"avatar_update_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==13 and len(cases)==416 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
