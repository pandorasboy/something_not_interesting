#!/usr/bin/env python3
"""Exact MutexPrimitive and CriticalSection constructor control flow.
Synthetic pthread attr init/settype/init normal-return contracts, not actual
pthread object representation, synchronization, error recovery or lifetime.
The original calls, argument addresses, type literal, description pointer
selection and untouched object bytes are independently checked."""
import argparse,hashlib,json,pathlib,struct,traceback
import job_game_dependency_inspection as ji
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,UC_MEM_WRITE
from unicorn import arm64_const as ac
sd=rb.sd
MUTEX=0x1432d24
CRITICAL=0x1432c04
ROOT=0x14061b8
DESC=0x187d1c0
INSPECT_SHA="ce58d2ec524b4a8fe425c0849732834f420fd80fbdc525f95530b47cb6a54377"
SIZE=64
BASE=0x800100
STACK=0x700000
SP=STACK+0x1000
STOP=0x500000
CASES=16
EXPECTED={
 MUTEX:(60,"c9a043f9477c3b7ddc1f1459dbce1f5631e533c5a0735b56f787993f38a5706b",
        {16:"_ZN11ubiservices10RootObjectC2Ev",24:"pthread_mutexattr_init",36:"pthread_mutexattr_settype",48:"pthread_mutex_init"}),
 CRITICAL:(84,"f93fcacfba18b23a0f818cafe2dc96cf5e2660971f6f958684992929597273f5",
           {24:"_ZN11ubiservices10RootObjectC2Ev",36:"_ZN11ubiservices14MutexPrimitiveC1Ev"}),
 ROOT:(16,"d53e8c59aa22c23dbfc99dd98e5e02cf4ba052a2905b2991bfe1edff9c0b9efa",{})}
def digest(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.loads(json.dumps(v))
def span(p,n):return set(range(p,p+n))
def derive(data,rank,native,inspection):
    assert digest(data)==mc.lift.SHA
    image,text,syms=sd.setup(data)
    assert canon(ji.scan(data,rank,native))==inspection
    rows={r["va"]:r for r in inspection["bodies"]}
    p=rb.Proof(image,text,syms,rank,native)
    raw={};bindings={};edges={};desc={}
    # The original symbol extent, exact body hash and full alias identity
    # are checked again. The old RootObject leaf is closure only.
    for va,(size,sha,expected) in EXPECTED.items():
        r=rows[va];b=p.exact(r);assert len(b)==size and digest(b)==sha
        assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
        assert set(ed["offset"] for ed in r["edges"])==set(expected)
        raw[va]=b
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",b,off)
            assert e["kind"]=="call" and rec==mc.STUBS[e["target"]] and rec["symbol"]==expected[off]
            assert w&0xfc000000==0x94000000 and va+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            if rec["kind"]=="defined_plt":
                target=ROOT if rec["symbol"].endswith("RootObjectC2Ev") else MUTEX
                assert rec["target_va"]==target
            else:
                assert rec["kind"]=="import_plt" and rec["target_va"]==0 and rec["symbol"].startswith("pthread_mutex")
            branch=rec["branch_va"];stub=image.file_bytes(branch,16)
            assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            raw[branch]=stub;bindings[branch]=rec;edges[va+off]=branch
        if va!=ROOT:
            p.new(r);desc[va]=dict(kind=int(va==CRITICAL),edges=r["edges"],aliases=r["aliases"])
        else:assert native[va]["machine_lift"]=="generated"
    b=raw[CRITICAL];a,w=struct.unpack_from("<II",b,60)
    imm=mc.lift.sign_value((((a>>5)&0x7ffff)<<2)|((a>>29)&3),21)
    assert a&0x9f00001f==0x90000000 and w&0xffc003ff==0x91000000
    assert ((CRITICAL+60)&~4095)+(imm<<12)+((w>>10)&4095)==DESC
    assert image.segment(DESC,1) and not image.overlaps_reloc(DESC,1)
    # This pointer is stored, never dereferenced; no guessed string content.
    desc[CRITICAL]["default_description_va"]=DESC
    return desc,raw,rows,dict(bindings=bindings,edges=edges,root_sha=EXPECTED[ROOT][1])
def fixture(va,d,seed,raw,shared):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];mode=seed//2
    receiver=BASE+4*kind
    name=0 if mode%2==0 else 0xa00000+mode*8
    line=(0xffffffff if mode==7 else mode*1234567)
    obj=bytes((17+i*13+seed)&255 for i in range(SIZE));want=bytearray(obj)
    # Explicit synthetic opaque successful pthread response. Only the four
    # chosen bytes are written by the fixture; no libc ABI or mutex-state
    # layout claim. The actual original body never reads the result bytes.
    initword=0x65430000|seed
    sd.put(want,4*kind,initword,4)
    if kind:sd.put(want,48,name or bias+DESC,8)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};eps={};stack_written=set();reads=set();writes=set();slot_reads=set();trace=[];events=[];bad=[]
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    bindings=shared["bindings"]
    active={va,ROOT,MUTEX}
    if not kind:active.discard(CRITICAL)
    for p,r in bindings.items():
        if r["symbol"]=="_ZN11ubiservices14MutexPrimitiveC1Ev" and not kind:continue
        target=r["target_va"]
        if not target:
            target=0x23000000+p;eps[target]=r
            mem(bias+target,bytes.fromhex("c0035fd6"));code[target]=0xd65f03c0
        active.add(p);slots[r["slot_va"]]=target
        mem(bias+r["slot_va"],(bias+target).to_bytes(8,"little"))
    for p in active:
        mem(bias+p,raw[p])
        for i,(w,) in enumerate(struct.iter_unpack("<I",raw[p])):
            code[p+4*i]=w;owners[p+4*i]=p
    mem(STACK,bytes([0x69])*0x1000);mem(BASE-16,b"\xa5"*16+obj+b"\x5a"*16)
    slot_bytes={bias+p+i for p in slots for i in range(8)}
    reg=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+i+seed for i in range(19,30)}
    for i,x in saved.items():u.reg_write(reg[i],x)
    u.reg_write(reg[0],BASE);u.reg_write(reg[1],name);u.reg_write(reg[2],line)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(reg[30],STOP)
    allowed_write=span(BASE+48,8) if kind else set()
    attr=SP-48*(kind+1)+40
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:fail(("uninitialized_stack",at,n))
            return
        if k!=UC_MEM_WRITE and s<=slot_bytes:slot_reads.update(s);return
        if k!=UC_MEM_WRITE or not s<=allowed_write:fail(("unexpected_memory",k,at,n));return
        writes.update(s)
    expected_names=["pthread_mutexattr_init","pthread_mutexattr_settype","pthread_mutex_init"]
    def step(uc,at,n,_):
        pc=at-bias
        if n!=4 or pc not in code:return fail(("unexpected_pc",pc))
        if pc in eps:
            rec=eps[pc];i=len(events)
            if i>=3 or rec["symbol"]!=expected_names[i]:return fail(("wrong_import",rec["symbol"]))
            site=MUTEX+(24,36,48)[i]
            assert uc.reg_read(reg[30])==bias+site+4 and uc.reg_read(reg[16])==bias+rec["slot_va"] and uc.reg_read(reg[17])==at
            assert trace[-4:]==list(range(rec["branch_va"],rec["branch_va"]+16,4))
            x0=uc.reg_read(reg[0]);x1=uc.reg_read(reg[1])
            if i==0:
                assert x0==attr
                uc.mem_write(attr,bytes(4));stack_written.update(span(attr,4));args=[attr]
            elif i==1:
                assert x0==attr and x1&0xffffffff==1 and bytes(uc.mem_read(attr,4))==bytes(4)
                uc.mem_write(attr,b"\x01\x00\x00\x00");args=[attr,1]
            else:
                assert x0==receiver and x1==attr and bytes(uc.mem_read(attr,4))==b"\x01\x00\x00\x00"
                uc.mem_write(receiver,initword.to_bytes(4,"little"));args=[receiver,attr]
            events.append(dict(id=i+1,symbol=rec["symbol"],site=site,slot=rec["slot_va"],endpoint=pc,args=args,response=0,synthetic_write=[attr if i<2 else receiver,4,(0,1,initword)[i]]))
            uc.reg_write(reg[0],0)
        trace.append(pc)
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    def invalid(uc,k,at,n,value,_):bad.append(("invalid",k,at,n));return False
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    try:u.emu_start(bias+va,STOP,count=512)
    except Exception:
        if not bad:raise
    assert not bad,bad
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP
    assert all(u.reg_read(reg[i])==v for i,v in saved.items())
    assert len(events)==3 and writes==allowed_write and not reads
    assert slot_reads==slot_bytes
    assert bytes(u.mem_read(BASE,SIZE))==want
    assert bytes(u.mem_read(BASE-16,16))==b"\xa5"*16 and bytes(u.mem_read(BASE+SIZE,16))==b"\x5a"*16
    assert trace.count(ROOT)==1+kind and trace.count(MUTEX)==1
    if kind:assert (CRITICAL+60 in trace)==(not name) and (CRITICAL+52 in trace)==bool(name)
    links=[STOP]
    for pc,nxt in zip(trace,trace[1:]+[STOP-bias]):
        w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:
                assert shared["edges"][pc]==nxt;links.append(bias+pc+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            rec=bindings[owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
        elif w&0xff000010==0x54000000:
            assert nxt in (pc+4,pc+4*mc.lift.sign_value((w>>5)&0x7ffff,19))
        else:assert nxt==pc+4
    assert not links
    inputs=[va,seed,kind,BASE,attr,name,line,bias+DESC,initword,*obj]
    result=[*want,*[x for e in events for x in [e["id"],*e["args"],e["response"]]]]
    return inputs+result,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(p-bias for p in slot_reads),events=events,inputs=inputs,result=result)
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    dep=tc.af.load_json(a.dependencies/"job-game-dependency-inspection.json",INSPECT_SHA)
    desc,raw,rows,shared=derive(data,rank,tc.current_catalog(a.catalog),dep)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"critical-section-constructors-fixtures.txt").open("w") as f:
        f.write("gt403-critical-section-constructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,s,raw,shared) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],descriptor=d,model="CriticalSectionConstructorsModel::Construct",native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=tc.af.INSPECTION,dependency_artifact=16629053523,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"critical-section-constructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","dependencies","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
