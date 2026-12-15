#!/usr/bin/env python3
"""Original typed auto_ptr reset and destruction dispatch. Distinct null,
same-owner and replacement paths; exact concrete primary D0 dispatch or
direct typed D1, original RootObject delete wrapper and synthetic typed
freeMemory<void> reference clearing. Teardown boundaries are explicit
normal-return nonmutating contracts, not actual destruction/heap/lifetime,
concurrency, exceptions, or arbitrary dynamic-type proof."""
import argparse,csv,json,pathlib,struct,subprocess,traceback
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16852918811
INV_SHA="203358b93c856d9f9a9055dd45c8c7d4c80a31045d35ad006531095f6cc3b19d"
SUMMARY_SHA="802ed0aad15fe19291ec8df7dd4e74dc350693c7181cdce7b23fa1334305005f"
TRANSITION_SHA="a88fe822b48e43179151e1a3da7071e4baf8a31648265d2b28b4a87fa19c2711"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUPS=("aa72331d2e4dcebb5a3bed7c7e0fd4a6e91e251e0244dfed457d452a553e29eb","a64318c70dc77122b4b72c4056ffa5fa9beffa26416aef87acdc511e3d700289","1994d749c1d4c2e37661e9c12f9d4052e56eed7469b607876aa523bd5cc15e34")
EXPECTED=(19,18,17)
EXCLUDED={0x1777564,0x177758c}
DELETE=0x1436b50;REF=0x151b1a8;SOURCE=0x187d7e0
CASES=32
OBJ=0x710100;OLD=0x720100;NEW=0x730100
MASK=(1<<64)-1
def read(i):
    raw=pinned(i/"catalog"/"native-functions.tsv",INV_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));current={int(r["elf_va"],16):r for r in rows}
    assert len(rows)==len(current)==57572
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA))
    t=json.loads(pinned(i/"catalog"/"catalog187-transition.json",TRANSITION_SHA))
    assert len(defined)==s["defined_dynamic_starts"]==48120 and len(base)==s["unique_modeled_dynamic_starts"]==t["new_modeled"]==30548
    assert s["elf_sha256"]==t["elf_sha256"]==lift.SHA and t["result_inventory_sha256"]==INV_SHA
    assert t["exact_delta"]==301 and t["new_native_compiled_cases"]==9632 and t["lost_prior_roots"]==t["duplicate_roots"]==0 and set(t["retained_excluded_roots"])==EXCLUDED and not base&EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    return current,defined,base,rank
def derive(data,current,defined,base,rank,lane):
    assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUPS[lane]];pending=[m for m in g["members"] if m["va"] not in base]
    assert len(pending)==EXPECTED[lane] and not {m["va"] for m in pending}&EXCLUDED
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};models={};rejected=[]
    type_symbols=list(sorted(proof.types))
    # Demangle the exact defined RTTI symbols, not guessed template encodings.
    demangled=subprocess.check_output(["c++filt"],input=("\n".join(type_symbols)+"\n").encode()).decode().splitlines()
    assert len(demangled)==len(type_symbols)
    types={}
    for s,n in zip(type_symbols,demangled):
        if n.startswith("typeinfo for "):types.setdefault(n[13:],[]).append(s)
    def exact(v):
        assert v in defined and v in symbols
        size,={n for n,_ in symbols[v]};assert size==int(current[v]["symbol_extent_bytes"]) and 4<=size<=65536 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v])
        if v in proof.deps:
            rr=proof.deps[v];assert (rr["size"],rr["body_sha256"],rr["aliases"])==(size,digest(b),aliases)
        return dict(va=v,size=size,body_sha256=digest(b),aliases=aliases,name=current[v]["name"],words=words(b))
    def bind(rr,off):
        v=rr["va"];b=image.file_bytes(v,rr["size"]);rec=proof.binding(rr,b,off)
        assert words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
        return rec
    delete=exact(DELETE);assert delete["size"]==48 and delete["body_sha256"]=="98b762a50ac46dbebe30239ee7a1f0f60d29d9c3365c6bf8b0b9393f638b1a8b" and current[DELETE]["semantic_model"]=="RootDeleteChainsModel::Delete"
    free=bind(proof.deps[DELETE],36)
    assert free["symbol"]=="_ZN11ubiservices10freeMemoryIvEEvRPT_14eal_mem_optypePKcj" and current[free["target_va"]]["semantic_model"]=="AllocatorFamiliesModel::FreeReference"
    freebody=exact(free["target_va"])
    di=list(dis.disasm(image.file_bytes(DELETE,48),DELETE));assert di[4].mnemonic=="adrp" and di[5].mnemonic=="add" and di[4].operands[1].imm+di[5].operands[2].imm==SOURCE and image.segment(SOURCE,1)
    def virtual(owner):
        # A concrete primary table, possibly derived from the static type.
        # Both D0 identity and unique nonvirtual zero-offset path are mandatory.
        goal=types.get(owner,[])
        if len(goal)!=1:raise ValueError("unproved_unique_static_RTTI:"+owner)
        for concrete,t in sorted(proof.tables.items(),key=lambda x:(x[0]!=owner,x[0])):
            if t["rtti_evidence"]=="null_rtti":continue
            rt="_ZTI"+t["vtable_symbol"][4:]
            path=proof.path(rt,goal[0])
            if not path:continue
            if image.file_bytes(t["vtable_va"],8)!=bytes(8) or image.overlaps_reloc(t["vtable_va"],8) or t["address_point"]!=t["vtable_va"]+16:continue
            slot=t["address_point"]+8
            target,binding=image.defined_function(rb.relocation(image,slot),set(symbols))
            if target is None or target not in defined:continue
            aliases=sorted(a for _,a in symbols[target])
            if not any(a.endswith("D0Ev") for a in aliases) or current[target]["name"].rsplit("::~",1)[0]!=concrete:continue
            # Verify same owner's D1/D2 at the preceding primary slot.
            prior,_=image.defined_function(rb.relocation(image,slot-8),set(symbols))
            if prior is None or not any(a.endswith(("D1Ev","D2Ev")) for _,a in symbols[prior]):continue
            if current[prior]["name"].rsplit("::~",1)[0]!=concrete:continue
            tb=exact(target)
            return dict(point=t["address_point"],slot=slot,concrete=concrete,static_owner=owner,rtti_path=path,relocation_kind=binding,target=tb,prior_slot_target=prior)
        raise ValueError("no_proved_primary_D0:"+owner)
    for rr in pending:
        v=rr["va"];proof.new(rr);b=proof.exact(rr);body=exact(v)
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for e in rr["edges"]:
            off=e["offset"];rec=bind(rr,off);ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==GROUPS[lane]
        try:
            name=rr["name"];assert name.startswith("std::auto_ptr<")
            owner=name[len("std::auto_ptr<"):name.rindex(">::")].strip()
            d=dict(root=body,kind=lane,owner=owner)
            if lane==0:
                assert rr["size"]==132 and [e["offset"] for e in rr["edges"]]==[60,68,108,116]
                des=bind(rr,60);de=bind(rr,68)
                target=exact(des["target_va"])
                assert des["symbol"].endswith("D1Ev") and target["name"].rsplit("::~",1)[0]==owner and de["target_va"]==DELETE and de["symbol"]=="_ZN11ubiservices10RootObjectdlEPv"
                assert bind(rr,108)["symbol"]=="_Unwind_Resume" and bind(rr,116)["symbol"]=="__cxa_call_unexpected"
                d.update(dtor=des,delete_binding=de,delete=delete,free_binding=free,free_target=freebody,target=target,dead=[108,116])
            else:
                assert rr["size"]==(140 if lane==1 else 68)
                assert [e["offset"] for e in rr["edges"]]==([120,128] if lane==1 else [])
                if lane==1:assert bind(rr,120)["symbol"]=="_Unwind_Resume" and bind(rr,128)["symbol"]=="__cxa_call_unexpected"
                off=80 if lane==1 else 56
                ins=list(dis.disasm(b,v));assert ins[off//4].mnemonic=="blr" and ins[off//4].op_str=="x1"
                d.update(virtual=virtual(owner),indirect=off,dead=[120,128] if lane==1 else [])
            models[v]=d
        except (ValueError,AssertionError,KeyError) as e:
            rejected.append(dict(va=v,name=rr["name"],diagnostic=traceback.format_exc(),reason=str(e)))
    assert len(models)+len(rejected)==EXPECTED[lane]
    return models,rejected
def replay(d,seed):
    root=d["root"]["va"];kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    obj=OBJ+(mode%4)*0x100;oldp=OLD+(mode%4)*0x100;newp=NEW+(mode%4)*0x100
    before=0 if mode%4==0 else oldp
    after=(0,oldp,newp,0, newp,oldp,0, newp)[mode%8] if kind!=2 else before
    # Mode 0 also tests null-to-null, mode 4 null-to-new.
    if mode%4==0 and after==oldp:after=newp
    active=bool(before and (kind==2 or before!=after))
    stored=kind!=2 and before!=after
    target=d["target"]["va"] if kind==0 else d["virtual"]["target"]["va"]
    point=0 if kind==0 else d["virtual"]["point"]
    expect_events=([[0,bias+target,before],[1,bias+d["free_target"]["va"],before]] if kind==0 else [[2,bias+target,before]]) if active else []
    handle=struct.pack("<QQ",before,0x123456789abcdef0^seed)
    payload=bytearray((seed*19+j*7)&255 for j in range(128));replacement=bytes((seed*11+j*13)&255 for j in range(128))
    if kind!=0:struct.pack_into("<Q",payload,0,bias+point)
    regions={obj:handle,oldp:bytes(payload),newp:replacement};rd=span(obj,8);wr=span(obj,8) if stored else set()
    if active and kind!=0:rd|=span(oldp,8)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls={};boundaries={};trace=[];events=[];reads=set();writes=set();slot_reads=set();stack_writes=set();returns=[STOP];last=[None];bad=[];resume=[None];released=False
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for i in dis.disasm(raw,v):
            assert i.address not in code
            code[i.address]=(i.mnemonic,i.op_str);owners[i.address]=v
    def binding(owner,off,r):
        v=r["branch_va"]
        if v not in bindings:body(v,r["words"])
        assert bindings.get(v,r)==r
        bindings[v]=r;calls[owner+off]=v
        assert slots.get(r["slot_va"],r["target_va"])==r["target_va"];slots[r["slot_va"]]=r["target_va"]
    body(root,d["root"]["words"])
    if kind==0:
        body(DELETE,d["delete"]["words"])
        binding(root,60,d["dtor"]);binding(root,68,d["delete_binding"]);binding(DELETE,36,d["free_binding"])
        body(target,d["target"]["words"][:1]);body(d["free_target"]["va"],d["free_target"]["words"][:1])
        boundaries[target]=(0,d["dtor"],root+60);boundaries[d["free_target"]["va"]]=(1,d["free_binding"],DELETE+36)
    else:
        body(target,d["virtual"]["target"]["words"][:1]);slots[d["virtual"]["slot"]]=target
        boundaries[target]=(2,None,root+d["indirect"])
    for p,t in slots.items():mem(bias+p,struct.pack("<Q",bias+t))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes([0x91])*0x8000);mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)};qsaved={i:0x123456789abcdef0+seed+i for i in range(8,16)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],obj);u.reg_write(regs[1],after);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if released and s&span(oldp,len(payload)):return fail(("post_release",at,size))
        if STACK<=at and at+size<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",at,size))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        else:return fail(("unexpected_access",k,at,size,hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias)))
    def step(uc,at,size,_):
        nonlocal released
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
                    rec=bindings[owners[prev]];assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
                elif op=="blr":
                    assert kind!=0 and prev==root+d["indirect"] and pc==target and uc.reg_read(regs[1])==at
                    returns.append(bias+prev+4)
                elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
                    assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
                else:assert pc==prev+4 and owners.get(pc)==owners[prev]
            if at==STOP:u.emu_stop();return
            assert pc-root not in d["dead"]
            trace.append(pc)
            if pc in boundaries:
                k,rec,site=boundaries[pc];lr=returns[-1]
                assert active and lr==bias+site+4 and uc.reg_read(regs[30])==lr
                if rec:
                    assert trace[-5:-1]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                    assert uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at
                else:assert trace[-2]==site and uc.reg_read(regs[1])==at
                x=uc.reg_read(regs[0])
                if k==1:
                    assert x==uc.reg_read(regs[29])+24 and span(x,8)<=stack_writes and struct.unpack("<Q",uc.mem_read(x,8))[0]==before
                    assert (uc.reg_read(regs[1]),uc.reg_read(regs[2]),uc.reg_read(regs[3]))==(5,bias+SOURCE,42)
                    uc.mem_write(x,bytes(8));released=True
                else:
                    assert x==before
                    if k==2:released=True
                event=[k,at,before]
                assert len(events)<len(expect_events) and event==expect_events[len(events)];events.append(event)
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;u.emu_stop();return
            if kind==0 and pc==DELETE+40:
                assert struct.unpack("<Q",uc.mem_read(uc.reg_read(regs[29])+24,8))[0]==0
            last[0]=pc
        except (AssertionError,ValueError,IndexError,KeyError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    nxt=bias+root
    for _ in range(len(expect_events)+1):
        resume[0]=None;u.emu_start(nxt,STOP+4,count=1024)
        assert not bad,(hex(root),seed,bad,trace)
        if resume[0] is None:break
        nxt=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and events==expect_events
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and slot_reads==(slot_bytes if active else set())
    assert released==active
    expected=struct.pack("<QQ",after,struct.unpack_from("<Q",handle,8)[0])
    for p,b in regions.items():
        assert bytes(u.mem_read(p,len(b)))==(expected if p==obj else b)
        assert bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16
    assert all(bytes(u.mem_read(bias+p,8))==struct.pack("<Q",bias+t) for p,t in slots.items())
    inp=[root,seed,kind,before,after,bias+target,bias+d["free_target"]["va"] if kind==0 else 0]
    result=[struct.unpack("<Q",u.mem_read(obj,8))[0],len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inp,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=events)
def generate(a):
    current,defined,base,rank=read(a.inputs);a.out.mkdir()
    models,rejected=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,defined,base,rank,a.lane)
    cases=[];accepted=[]
    with (a.out/"auto_ptr_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-auto-ptr-frontier-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,name=current[v]["name"],diagnostic=traceback.format_exc()));continue
            accepted.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=RANK,lane=a.lane,descriptors={v:models[v] for v in accepted},models=accepted,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"auto_ptr_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(accepted)+len(rejected)==EXPECTED[a.lane] and accepted
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=range(3),required=True);generate(p.parse_args())
