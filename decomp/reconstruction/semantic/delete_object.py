#!/usr/bin/env python3
"""Actual typed deleteObject pointer clear, primary D1/D2 dispatch and original
typed freeMemory reference wrapper. Nonmutating, normally returning exact
typed destructor and EalMemFree boundaries; no actual lifetime/heap/unwind."""
import argparse,csv,json,pathlib,struct,subprocess,traceback
import notification_deque as nd
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUP="d53ddc220dbf0fa019d5f52381d486209f747f738877c4bf42b0faa083eaf374"
ROOTS=(0x1513454,0x15134b8,0x15157c8,0x1515a30,0x1518778,0x151aaa4,0x151ab08,0x151c0b8,0x151ccd8,0x151fda0,0x1526440,0x1526c78,0x15412dc,0x15444b8,0x155d368)
FREE=0x1401c80;CASES=32;PARENT=nd.PARENT
OBJ=0x710100;PAYLOAD=0x720100;SOURCE=0x730100;MASK=(1<<64)-1
def read(i):return nd.read(i)
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"notification-delete-inspection.json",nd.INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and set(ROOTS)<=set(ins["roots"])
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==len(ins["bodies"])==76
    g=proof.groups[GROUP];pending={r["va"]:r for r in g["members"] if r["va"] not in base and r["va"] not in ledger}
    assert set(pending)==set(ROOTS) and not set(ROOTS)&baseline.EXCLUDED
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    ts=sorted(proof.types);names=subprocess.check_output(["c++filt"],input=("\n".join(ts)+"\n").encode()).decode().splitlines();assert len(ts)==len(names)
    types={}
    for t,n in zip(ts,names):
        if n.startswith("typeinfo for "):types.setdefault(n[13:],[]).append(t)
    def exact(v):
        assert v in defined and v in symbols
        n,={x for x,_ in symbols[v]};assert n==int(current[v]["symbol_extent_bytes"]) and 4<=n<=65536 and n%4==v%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n)
        result=dict(va=v,name=current[v]["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(b),words=words(b))
        if v in rows:assert all(result[k]==rows[v][k] for k in ("name","size","aliases","body_sha256"))
        if v in proof.deps:assert all(result[k]==proof.deps[v][k] for k in ("size","aliases","body_sha256"))
        return result,b
    def binding(v,b,off,rr):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000
        p=v+off+4*lift.sign_value(w&0x3ffffff,26);rec=mc.STUBS[p]
        assert rec==rr["binding"] and rr["target"]==p and rr["offset"]==off and rec["kind"]=="defined_plt" and words(image.file_bytes(p,16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
        return rec
    def virtual(owner):
        goal=types.get(owner,[])
        if len(goal)!=1:raise ValueError("unproved_static_RTTI:"+owner)
        for concrete,t in sorted(proof.tables.items(),key=lambda z:(z[0]!=owner,z[0])):
            if t["rtti_evidence"]=="null_rtti":continue
            rt="_ZTI"+t["vtable_symbol"][4:]
            path=proof.path(rt,goal[0])
            if not path or image.file_bytes(t["vtable_va"],8)!=bytes(8) or image.overlaps_reloc(t["vtable_va"],8) or t["address_point"]!=t["vtable_va"]+16:continue
            slot=t["address_point"]
            d,binding_kind=image.defined_function(rb.relocation(image,slot),set(symbols))
            d0,_=image.defined_function(rb.relocation(image,slot+8),set(symbols))
            if d is None or d0 is None:continue
            if not any(a.endswith(("D1Ev","D2Ev")) for _,a in symbols[d]) or not any(a.endswith("D0Ev") for _,a in symbols[d0]):continue
            if any(current[x]["name"].rsplit("::~",1)[0]!=concrete for x in (d,d0)):continue
            dt,_=exact(d);dd,_=exact(d0)
            return dict(point=slot,slot=slot,static_owner=owner,concrete=concrete,rtti_path=path,target=dt,deleting_slot=dd,relocation_kind=binding_kind)
        raise ValueError("no_proved_primary_D1:"+owner)
    free,fb=exact(FREE);assert free["size"]==132 and current[FREE]["semantic_model"]=="AllocatorFamiliesModel::Free"
    models={};rejected=[]
    for v in ROOTS:
        rr=pending[v];proof.new(rr);b=proof.exact(rr);root,raw=exact(v);assert b==raw and len(b)==100 and rr["indirect_sites"]==[68] and not rr["candidate_relocated_adrp_ldr_references"]
        rec=binding(v,b,88,rr["edges"][0]);assert len(rr["edges"])==1
        assert rows[v]["edges"]==[{k:rr["edges"][0][k] for k in ("offset","target","binding")}]
        ws=list(struct.unpack("<25I",b));ws[22]&=0xfc000000;assert digest(struct.pack("<25I",*ws))==GROUP
        instr=[[x.mnemonic,x.op_str] for x in dis.disasm(b,v)];assert instr==rows[v]["asm"] and instr[17]==["blr","x1"] and instr[15]==["ldr","x1, [x0]"]
        owner=rr["name"].split("deleteObject<",1)[1].rsplit(">(",1)[0].strip()
        f=rec["target_va"];fr,frb=exact(f);assert f in base and fr["size"]==52 and current[f]["semantic_model"]=="AllocatorFamiliesModel::FreeReference"
        assert fr["name"].startswith("void ubiservices::freeMemory<") and fr["name"].split("freeMemory<",1)[1].rsplit(">(",1)[0].strip()==owner
        er=binding(f,frb,32,rows[f]["edges"][0]);assert len(rows[f]["edges"])==1 and er["target_va"]==FREE and er["symbol"]=="_Z10EalMemFreePv"
        assert [[x.mnemonic,x.op_str] for x in dis.disasm(frb,f)]==rows[f]["asm"]
        try:q=virtual(owner)
        except ValueError as e:rejected.append(dict(va=v,name=root["name"],reason=str(e),body_sha256=root["body_sha256"]));continue
        models[v]=dict(root=root,virtual=q,free_ref=fr,ref_binding=rec,free=free,free_binding=er)
    assert len(models)+len(rejected)==15 and models
    return models,rejected
def replay(d,seed):
    root=d["root"]["va"];dt=d["virtual"]["target"]["va"];fr=d["free_ref"]["va"]
    mode=seed//2;bias=0x40000000+((seed&1)<<32);obj=OBJ+(mode%4)*0x100;ptr=PAYLOAD+(mode%4)*0x100;source=SOURCE+(mode%4)*0x100;line=(0,1,42,127,0x7fffffff,0xffffffff,65537,17)[mode%8]
    before=0 if mode%4==0 else ptr
    handle=struct.pack("<QQ",before,0x123456789abcdef0^seed)
    payload=bytearray((seed*19+j*7)&255 for j in range(128));struct.pack_into("<Q",payload,0,bias+d["virtual"]["point"])
    regions={obj:handle,ptr:bytes(payload),source:b"typed-delete-fixture\0"}
    expected=struct.pack("<QQ",0,struct.unpack_from("<Q",handle,8)[0])
    rd=span(obj,8)|(span(ptr,8) if before else set());wr=span(obj,8)
    plan=[[0,bias+dt,before],[1,bias+fr,5,source,line,before],[2,bias+FREE,before]] if before else []
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};calls={};trace=[];events=[];reads=set();writes=set();slot_reads=set();stack_writes=set();returns=[STOP];last=[None];bad=[];resume=[None];released=False
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(v,ws):
        raw=b"".join(int(w,16).to_bytes(4,"little") for w in ws);mem(bias+v,raw)
        for x in dis.disasm(raw,v):
            assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=v
    for v in (d["root"],d["free_ref"]):body(v["va"],v["words"])
    for v in (d["virtual"]["target"],d["free"]):body(v["va"],v["words"][:1])
    for owner,off,rec in ((root,88,d["ref_binding"]),(fr,32,d["free_binding"])):
        p=rec["branch_va"];body(p,rec["words"]);bindings[p]=rec;calls[owner+off]=p;slots[rec["slot_va"]]=rec["target_va"]
    slots[d["virtual"]["slot"]]=dt
    for p,t in slots.items():mem(bias+p,struct.pack("<Q",bias+t))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)};qsaved={i:0x123456789abcdef0+seed+i for i in range(8,16)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    for i,x in enumerate((obj,source,line)):u.reg_write(regs[i],x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+x,8) for x in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if released and s&span(ptr,len(payload)):return fail(("post_release",at,size))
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
                    assert prev==root+68 and pc==dt and uc.reg_read(regs[1])==at;returns.append(bias+prev+4)
                elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
                    assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
                else:assert pc==prev+4 and owners.get(pc)==owners[prev]
            if at==STOP:u.emu_stop();return
            trace.append(pc)
            if pc==fr:
                assert before and len(events)==1 and uc.reg_read(regs[30])==bias+root+92 and trace[-5:-1]==list(range(d["ref_binding"]["branch_va"],d["ref_binding"]["branch_va"]+16,4))
                x=[uc.reg_read(regs[j]) for j in range(4)]
                assert x==[SP-8,5,source,line] and span(x[0],8)<=stack_writes and struct.unpack("<Q",uc.mem_read(x[0],8))[0]==before
                assert bytes(uc.mem_read(obj,8))==bytes(8)
                ev=[1,at,5,source,line,before];assert ev==plan[len(events)];events.append(ev)
            if pc in (dt,FREE):
                assert before and bytes(uc.mem_read(obj,8))==bytes(8) and uc.reg_read(regs[0])==before
                lr=returns[-1];assert uc.reg_read(regs[30])==lr
                if pc==dt:
                    assert trace[-2]==root+68 and lr==bias+root+72 and uc.reg_read(regs[1])==at
                    ev=[0,at,before]
                else:
                    rec=d["free_binding"];assert lr==bias+fr+36 and trace[-5:-1]==list(range(rec["branch_va"],rec["branch_va"]+16,4)) and uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at
                    ev=[2,at,before];released=True
                assert ev==plan[len(events)];events.append(ev)
                for j in range(19):uc.reg_write(regs[j],0x6a000000+seed*32+j)
                resume[0]=returns.pop();last[0]=None;u.emu_stop();return
            if pc==root+92 and before:assert bytes(uc.mem_read(SP-8,8))==bytes(8)
            last[0]=pc
        except (AssertionError,ValueError,IndexError,KeyError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    nxt=bias+root
    for _ in range(3):
        resume[0]=None;u.emu_start(nxt,STOP+4,count=1024)
        assert not bad,(hex(root),seed,bad,trace)
        if resume[0] is None:break
        nxt=resume[0]
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and not returns and events==plan and released==bool(before)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[j])==x for j,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&MASK)==x for j,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and slot_reads==(slot_bytes if before else set())
    for p,b in regions.items():
        assert bytes(u.mem_read(p,len(b)))==(expected if p==obj else b)
        assert bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16
    assert all(bytes(u.mem_read(bias+p,8))==struct.pack("<Q",bias+t) for p,t in slots.items())
    inputs=[root,seed,before,bias+dt,bias+fr,bias+FREE,source,line]
    result=[struct.unpack("<Q",u.mem_read(obj,8))[0],len(events),*[x for e in events for x in e]]
    return dict(va=root,seed=seed,inputs=inputs,result=result,events=events,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads))
def generate(a):
    a.out.mkdir();models,rejected=derive(a.inputs);cases=[];accepted=[]
    with (a.out/"delete_object_fixtures.txt").open("w") as f:
        f.write("gt403-delete-object-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            accepted.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=accepted,descriptors={v:models[v] for v in accepted},cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"delete_object_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(accepted)+len(rejected)==15 and accepted and not any("diagnostic" in x for x in rejected)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
