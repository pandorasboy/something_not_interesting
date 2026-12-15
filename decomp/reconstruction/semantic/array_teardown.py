#!/usr/bin/env python3
"""Actual deleteArray header traversal, reference clearing, and JsonWriter /
FlumeLog ownership teardown. Original freeMemory wrapper executes; only
EalMemFree is a typed synthetic release boundary. Null or bounded initialized
arrays, null or surviving SmartPtr counts; no real allocator/lifetime/unwind."""
import argparse,csv,json,pathlib,struct,traceback
import member_ownership as mo
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import bulk_shared_families as bs
from refcounted_base_destructors import mc,sd
from ordered_tree_single_erase import pinned
from deleting_wrapper_bulk import words,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span
from vector_capacity_families import asm
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16855928134
PARENT_SHA="6ed45e1bc7dc3638646bf119c1a8aca896559a2e1f777917fc9d78331a581916"
PARENT_SUMMARY="e7fdbfb1a80348abd66f150b628e3e5c7f9b214ad28646b3261915ed34030180"
GROUP="657439220b2a34c636fdbb25aab9b87b9cff6fd4eba5d3d248911f5f4bc6f36e"
ARRAYS=(0x15128ac,0x1513968,0x15154ac,0x151d55c)
WRITER=0x142d760;FLUME=0x1435938;JSON=0x155332c;ROOTS=(*ARRAYS,WRITER,FLUME)
HEADER=0x1436a20;FREE_REF=0x151b228;FREE=0x1401c80;SOURCE=0x187c8f8
OBJ=0x810100;CTRL=(0x910100,0x920100);HEAP=0xb00100;HEAP_SIZE=1024;SRC=0xc00100
SIZE=128;CASES=32;MASK=(1<<64)-1
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==75 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==2400
    assert summary["verified_union_count"]==30623 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED
    assert ledger[JSON]["model"]=="MemberOwnershipModel::Destroy" and ledger[JSON]["native_compiled_cases"]=="32"
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert bs.digest(data)==mc.lift.SHA
    class PriorInputs:
        def __truediv__(self,k):return i/("prior187c" if k=="parent" else k)
    # Re-derive actual Json/String/RefCountedObject ownership proofs without
    # editing their already verified inputs or historical model.
    ds,raw,prior_records,shared,string_rec,dead=mo.derive(PriorInputs())
    image,text,symbols=sd.setup(data)
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",bs.INSPECT_SHA))
    p=rb.Proof(image,text,symbols,rank,current)
    hp=rb.Proof(image,text,symbols,old,current)
    records={};bindings={};calls={};active_bodies={}
    def exact(v,row):
        b=p.exact(row)
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==row["name"]
        if v in raw:assert raw[v]==b
        raw[v]=b
        return b
    def bind(row,b,off):
        rec=p.binding(row,b,off);t=rec["target_va"]
        assert rec["symbol"] in [a for _,a in symbols[t]]
        at=rec["branch_va"];assert words(image.file_bytes(at,16))==rec["words"]
        return rec
    def record(v,row,b):
        assert v not in base and v not in ledger and v not in baseline.EXCLUDED
        p.new(row);records[v]=dict(va=v,name=row["name"],size=len(b),aliases=row["aliases"],body_sha256=row["body_sha256"],words=words(b))
    group=p.groups[GROUP];assert {r["va"] for r in group["members"]}==set(ARRAYS) and group["count"]==4
    arr={}
    for row in group["members"]:
        v=row["va"];b=exact(v,row);record(v,row,b)
        assert len(b)==160 and [e["offset"] for e in row["edges"]]==[56,148]
        norm=list(struct.unpack("<40I",b))
        for off in (56,148):norm[off//4]&=0xfc000000
        assert bs.digest(struct.pack("<40I",*norm))==GROUP
        h=bind(row,b,56);f=bind(row,b,148)
        assert h["target_va"]==HEADER and h["symbol"]=="_ZN11ubiservices11ArrayHeader17getArrayHeaderPtrEPv"
        assert f["target_va"]==FREE_REF and f["symbol"]=="_ZN11ubiservices10freeMemoryIvEEvRPT_14eal_mem_optypePKcj"
        arr[v]=dict(header=h,free=f)
    row=p.deps[HEADER];b=exact(HEADER,row);assert HEADER in base and current[HEADER]["machine_lift"]=="generated"
    assert not row["edges"] and asm(b,HEADER)==[("sub","sp, sp, #0x10"),("str","x0, [sp, #8]"),("mov","x0, #-8"),("ldr","x1, [sp, #8]"),("add","x0, x1, x0"),("add","sp, sp, #0x10"),("ret","")]
    row=p.deps[FREE_REF];b=exact(FREE_REF,row)
    assert FREE_REF in base and current[FREE_REF]["semantic_model"]=="AllocatorFamiliesModel::FreeReference" and len(b)==52
    free=bind(row,b,32);assert free["target_va"]==FREE and free["symbol"]=="_Z10EalMemFreePv"
    row=hp.deps.get(FREE) or next(m for g in old["groups"] for m in g["members"] if m["va"]==FREE)
    b=exact(FREE,row);assert len(b)==132 and FREE in base and current[FREE]["semantic_model"]=="AllocatorFamiliesModel::Free"
    free_identity=dict(va=FREE,size=len(b),body_sha256=row["body_sha256"],aliases=row["aliases"],binding=free)
    row=p.deps[WRITER];b=exact(WRITER,row);record(WRITER,row,b)
    q=p.vptr(row,b,20,24)
    es={e["offset"]:bind(row,b,e["offset"]) for e in row["edges"]}
    assert len(b)==136 and set(es)=={60,72,92,112,120} and es[72]==es[112]
    assert es[60]["target_va"]==ARRAYS[0] and es[72]["target_va"]==JSON and es[92]["symbol"]=="_ZN11ubiservices10RootObjectdlEPv" and es[120]["symbol"]=="_Unwind_Resume"
    assert struct.unpack_from("<I",b,40)[0]==0x9100c002 and struct.unpack_from("<I",b,68)[0]==0x91002000
    aw,lw=struct.unpack_from("<II",b,44)
    assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000001
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((WRITER+44)&~4095)+(imm<<12)+((lw>>10)&4095)==SOURCE
    s=image.file_bytes(SOURCE,256);assert s and b"\0" in s
    s=s[:s.index(b"\0")+1];assert image.immutable(SOURCE,len(s))==s
    writer=dict(point=q,array=es[60],json=es[72],source=SOURCE,source_bytes=list(s),line=127,dead=[92,112,120])
    row=next(m for g in old["groups"] for m in g["members"] if m["va"]==FLUME) if FLUME not in hp.deps else hp.deps[FLUME]
    b=exact(FLUME,row);record(FLUME,row,b)
    es={e["offset"]:bind(row,b,e["offset"]) for e in row["edges"]}
    assert len(b)==80 and set(es)=={24,36,56,64} and es[36]==es[56] and es[24]["target_va"]==mo.STRING and es[36]["target_va"]==WRITER and es[64]["symbol"]=="_Unwind_Resume"
    assert struct.unpack_from("<I",b,20)[0]==0x91014000 and struct.unpack_from("<I",b,32)[0]==0x91002000
    flume=dict(string=es[24],writer=es[36],dead=[56,64])
    assert set(records)==set(ROOTS)
    return dict(arrays=arr,writer=writer,flume=flume,free=free_identity,json=ds[JSON],ref=ds[mo.REF],string=string_rec,smart={v:shared[v] for v in (mo.SMARTS[0],mo.SMARTS[2])}),raw,records
def fixture(v,seed,d,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;active=bool(mode&1)
    count=(0,1,2,3,5,7,11,15)[mode//2]
    off=(8,16,32,64)[(mode//2)%4];ptr=HEAP+off if active else 0
    obj=bytearray((seed*19+j*7)&255 for j in range(SIZE))
    ctrls=[bytearray((seed*13+j*11+k)&255 for j in range(32)) for k in range(2)]
    heap=bytearray((seed*3+j*17)&255 for j in range(HEAP_SIZE))
    sd.put(heap,off-8,count,4);sd.put(heap,off-4,off,4)
    for k,c in enumerate(ctrls):sd.put(c,8,(2,3,7,17,31,255,0x7ffffffe,0x7fffffff)[(mode+k)%8],4)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls]
    rd=set();wr=set();slots={};bindings={};calls={};bodies={v};dead=set();events=[];store_events=[];entered=[];smart_events=[];dec_events=[]
    field=None;arr_root=None;arr_arg=None;src=SRC;line=(0x17+seed*3)&0xffffffff
    def slot(s,t):
        assert slots.get(s,t)==t;slots[s]=t
    def bind(owner,off,rec,execute=True):
        t=rec["target_va"];p=rec["branch_va"];assert t in raw
        bindings[p]=rec;calls[owner+off]=p;slot(rec["slot_va"],t)
        if execute:bodies.add(t)
    def store(t,q,o,initial=True):
        x=bias+q["point"];slot(q["got"],q["table"])
        if initial:sd.put(obj,o,x,8)
        sd.put(want,o,x,8);wr.update(span(OBJ+o,8));store_events.append([OBJ+o,x])
        entered.append(t)
    def smart(t,o,k):
        p=CTRL[k] if mode&(2<<k) else 0
        sd.put(obj,o,p,8);sd.put(want,o,0,8);rd.update(span(OBJ+o,8));wr.update(span(OBJ+o,8))
        smart_events.append([t,OBJ+o]);s=d["smart"][t]
        bind(t,20,s["exchange"])
        if p:
            bind(t,44,s["decref"]);bind(bs.DECREF,20,s["decrement"])
            rd.update(span(p+8,4));wr.update(span(p+8,4));sd.put(wc[k],8,sd.get(ctrls[k],8,4)-1,4)
            dec_events.append(p)
        dead.add(bs.DECREF+60)
    def string(o):
        bind(mo.STRING,16,d["string"]);smart(mo.SMARTS[2],o,1)
    def array(t,o):
        nonlocal field,arr_root,arr_arg
        field=o;arr_root=t;arr_arg=OBJ+o
        sd.put(obj,o,ptr,8);sd.put(want,o,0,8);rd.update(span(OBJ+o,8));wr.update(span(OBJ+o,8))
        if active:
            rd.update(span(HEAP+off-8,8))
            bind(t,56,d["arrays"][t]["header"]);bind(t,148,d["arrays"][t]["free"]);bind(FREE_REF,32,d["free"]["binding"],False)
            events.append(HEAP)
    def writer(o):
        nonlocal src,line
        q=d["writer"];store(WRITER,q["point"],o);src=bias+SOURCE;line=127
        bind(WRITER,60,q["array"]);array(ARRAYS[0],o+48)
        bind(WRITER,72,q["json"]);j=d["json"];store(JSON,j["point"],o+8)
        bind(JSON,44,j["member"]);smart(mo.SMARTS[0],o+24,0)
        bind(JSON,52,j["base"]);store(mo.REF,d["ref"]["point"],o+8,False)
        dead.update(WRITER+x for x in q["dead"]);dead.update(JSON+x for x in (72,88,96));dead.add(mo.REF+48)
    if v in ARRAYS:array(v,0)
    elif v==WRITER:writer(0)
    else:
        bind(FLUME,24,d["flume"]["string"]);string(80)
        bind(FLUME,36,d["flume"]["writer"]);writer(8)
        dead.update(FLUME+x for x in d["flume"]["dead"])
    # Preserve initialized bytes not written by native code.
    for j in range(SIZE):
        if OBJ+j not in wr:want[j]=obj[j]
    regions={OBJ:bytes(obj),CTRL[0]:bytes(ctrls[0]),CTRL[1]:bytes(ctrls[1]),HEAP:bytes(heap),SRC:b"array-fixture\0"}
    expected={OBJ:bytes(want),CTRL[0]:bytes(wc[0]),CTRL[1]:bytes(wc[1]),HEAP:bytes(heap),SRC:regions[SRC]}
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};trace=[];reads=set();writes=set();slot_reads=set();stack_writes=set();returns=[STOP];last=[None];resume=[None];bad=[];freed=set();actual=[];stores=[];smarts=[];decs=[];actual_ref=[];array_args=[]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def body(t,b):
        mem(bias+t,b)
        for x in dis.disasm(b,t):
            assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=t
        assert sum(1 for x in code if owners[x]==t)*4==len(b)
    for t in sorted(bodies):body(t,raw[t])
    for t,rec in sorted(bindings.items()):body(t,b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]))
    if active:mem(bias+FREE,raw[FREE][:4])
    for s,t in slots.items():mem(bias+s,(bias+t).to_bytes(8,"little"))
    if v not in ARRAYS:mem(bias+SOURCE,bytes(d["writer"]["source_bytes"]))
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[0],OBJ)
    if v in ARRAYS:u.reg_write(regs[1],src);u.reg_write(regs[2],line)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    slot_bytes=set().union(*(span(bias+s,8) for s in slots))
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,val,_):
        s=span(at,n)
        if s&freed:return fail(("access_after_release",at,n))
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        elif k==UC_MEM_WRITE and s<=wr:
            writes.update(s)
            if [at,val&MASK] in store_events:stores.append([at,val&MASK])
        else:fail(("unexpected_access",k,at,n))
    def step(uc,at,n,_):
        pc=at-bias
        try:
            assert n==4 and (pc in code or (active and pc==FREE)) and pc not in dead
            prev=last[0]
            if prev is not None:
                op,args=code[prev]
                if op in ("b","bl"):
                    assert pc==int(args[1:],0)
                    if owners.get(pc)!=owners[prev]:assert calls.get(prev)==pc
                    if op=="bl":returns.append(bias+prev+4)
                elif op=="ret":assert returns and at==returns.pop()
                elif op=="br":
                    rec=bindings[owners[prev]];assert prev==rec["branch_va"]+12 and pc==slots[rec["slot_va"]]
                elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
                    assert pc in (prev+4,int(args.rsplit("#",1)[1],0)) and owners.get(pc)==owners[prev]
                else:assert pc==prev+4 and owners.get(pc)==owners[prev]
            if pc==arr_root:
                args=[uc.reg_read(regs[0]),uc.reg_read(regs[1]),uc.reg_read(regs[2])&0xffffffff]
                assert args==[arr_arg,src,line];array_args.append(args)
            if pc==HEADER:assert uc.reg_read(regs[0])==ptr
            if pc==FREE_REF:
                x=[uc.reg_read(regs[i]) for i in range(4)]
                assert x==[uc.reg_read(ac.UC_ARM64_REG_SP)+0x30,6,src,line]
                assert int.from_bytes(uc.mem_read(x[0],8),"little")==HEAP and int.from_bytes(uc.mem_read(arr_arg,8),"little")==0
                actual_ref.append([6,src,line,HEAP])
            if pc==arr_root+152 and active:
                assert int.from_bytes(uc.mem_read(uc.reg_read(ac.UC_ARM64_REG_SP)+0x30,8),"little")==0
            if pc in d["smart"]:smarts.append([pc,uc.reg_read(regs[0])])
            if pc==bs.DECREF:decs.append(uc.reg_read(regs[0]))
            if pc==FREE:
                rec=d["free"]["binding"]
                assert active and not actual and trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
                assert returns[-1]==bias+FREE_REF+36 and uc.reg_read(regs[30])==returns[-1] and uc.reg_read(regs[16])==bias+rec["slot_va"] and uc.reg_read(regs[17])==at
                assert uc.reg_read(regs[0])==HEAP and len(actual_ref)==1
                actual.append(HEAP);freed.update(span(HEAP,HEAP_SIZE))
                for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
                resume[0]=returns.pop();last[0]=None;uc.emu_stop();return
            trace.append(pc);last[0]=pc
        except (AssertionError,KeyError,ValueError,IndexError) as e:fail(("control",pc,str(e)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+v
    for _ in range(2):
        resume[0]=None;u.emu_start(at,STOP,count=16384)
        assert not bad,(hex(v),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and returns==[STOP] and code[last[0]][0]=="ret"
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr,(reads^rd,writes^wr)
    assert stores==store_events and smarts==smart_events and decs==dec_events
    assert array_args==[[arr_arg,src,line]] and len(actual_ref)==int(active)
    assert trace.count(arr_root+72)==(count if active else 0) and trace.count(arr_root+88)==(count+1 if active else 0)
    assert trace.count(HEADER)==trace.count(FREE_REF)==int(active)
    assert trace.count(bs.DECREF)==trace.count(bs.DEC)==len(dec_events)
    assert slot_reads==slot_bytes
    assert all(bytes(u.mem_read(p,len(b)))==expected[p] and bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert all(bytes(u.mem_read(bias+s,8))==(bias+t).to_bytes(8,"little") for s,t in slots.items())
    vals=[v,seed,bias+d["writer"]["point"]["point"],bias+d["ref"]["point"]["point"],*obj,*ctrls[0],*ctrls[1],*heap]
    result=[*expected[OBJ],*expected[CTRL[0]],*expected[CTRL[1]],*expected[HEAP],len(actual),*actual,count if active else 0,*([6,src,line,HEAP] if active else [])]
    return dict(va=v,seed=seed,inputs=vals,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,free_ref_arguments=actual_ref,vptr_stores=stores,smart=smarts,dec=decs)
def generate(a):
    a.out.mkdir()
    try:d,raw,records=derive(a.inputs)
    except Exception:
        (a.out/"array_teardown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"array_teardown_fixtures.txt").open("w") as f:
        f.write("gt403-array-teardown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d,raw) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,models=models,records=records,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"array_teardown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==6 and len(cases)==192 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
