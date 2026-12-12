#!/usr/bin/env python3
"""Exact bounded allocator families, executing the original header/accounting
closure. Synthetic malloc/memset/free and successful lock/unlock only.
Existing-key singleton tree or reentrant counter; no insertion, erase,
invalid alignment, actual allocator, contention, or unwind equivalence."""
import argparse,collections,csv,hashlib,json,pathlib,struct,sys,traceback
import scale_family_evidence as sc
from scale_family_evidence import df,Image,relocation,lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
import fde_batch as fde
CATALOG=16612218717
INVENTORY_SHA="25cb8071abaf16b4427b9950b246cfe15a264df46a4b9c4297f79934fde6a333"
INSPECTION=16609809024
INSPECT_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
CLOSURE_SHA="189fcbbd827af3412ae02580ba8081ae4c011e062b6bca6d940c9d2d5996c68c"
FDE_SHA="6f36c1acd1eb8bb97cb3be06434422f062a9cbbabdfd26818a96d13d17c60d3b"
ALLOC="6067479975943d2fc35caad0742d67ac7fd1c85578cd9d6fa78a2e621f5d61fb"
FREE="4d95d4d9c2debeb0a69e266f4ce0075b92d1b8af5ed2362dee1cb492ab0c5497"
A=0x1401a8c;F=0x1401c80;REF=0x151b228
CORE={A,F,REF,0x1400dc0,0x1400df0,0x1400fd0,0x1401178,0x1401258,0x1401370,0x1402018,0x1400f94,0x1400fb0,0x140208c,0x14020b4,0x14020d4,0x1402190,0x14021b4,0x14025a4,0x14025bc,0x1402684,0x140279c,0x14029f0,0x1402a08,0x1402aa4,0x1402ad0,0x1402b04,0x1402ca4,0x1402dfc,0x1402840,0x1402990,0x1402ea4,0x1403084,0x14030b0,0x1403240}
# Sites outside the fixture domain must fail even if their targets happen
# to have been mapped by another active edge.
FORBIDDEN={0x140102c,0x14010b8,0x1401320,0x1401330,0x140133c,0x1401440,0x140147c,0x14014c4,0x1401b30,0x1401b38,0x1401cec,0x1401cf4,0x1402654,0x1402674,0x1402a74}
IMPORTS={0x1400de4:(1,"pthread_mutex_lock",0x957c40),0x140104c:(2,"malloc",0x954260),0x14010d4:(3,"memset",0x94fbd0),0x1401198:(4,"free",0x94dac0),0x1400e04:(5,"pthread_mutex_unlock",0x9994e0)}
GLOBALS={0x1df9270:0x1f200f0,0x1dfc260:0x1f200f8,0x1dfd400:0x1f20100,0x1dff458:0x1f20108}
G=0x1f200f0;MUTEX=0x1f20068
COUNTER=0x900100;NODE=0xa00100;HANDLE=0xb00100;HEAP=0xc00100
STACK=0x700000;SP=STACK+0x8000;STOP=0x600000
CASES=16
MASK=(1<<64)-1
def digest(b):return hashlib.sha256(b).hexdigest()
def get(b,off,n=8):return int.from_bytes(b[off:off+n],"little")
def put(b,off,v,n=8):b[off:off+n]=v.to_bytes(n,"little")
def span(p,n):return set(range(p,p+n))
def load_json(p,sha):
    b=p.read_bytes();assert digest(b)==sha
    return json.loads(b)
def derive(data,rank,prior,extra):
    assert digest(data)==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    fdes,_=fde.fde_extents(data,text,symbols)
    for r in (rank,prior,extra):assert r["elf_sha256"]==lift.SHA and r["coverage_credit"]==0 and r["source_catalog_artifact"]==sc.CATALOG
    assert prior["inspection_artifact"]==INSPECTION and extra["previous_artifact"]==16611937084
    rows={r["va"]:r for report in (prior,extra) for r in report["bodies"]};assert CORE<=rows.keys()
    raw={};edges={};slots={};bindings={};global_proof=[]
    def extent(va,size,sha,aliases):
        if va in symbols:
            assert {n for n,_ in symbols[va]}=={size} and sorted(n for _,n in symbols[va])==aliases
        else:
            assert va in (0x1400f94,0x1400fb0) and rows[va]["fde_evidence"]==fdes[va] and fdes[va]["size"]==size and aliases==[]
        assert 4<=size<=1024 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==sha
        return b
    def branch(va,site,b,rec,target):
        word,=struct.unpack_from("<I",b,site-va)
        assert word&0xfc000000==0x94000000 and site+4*lift.sign_value(word&0x3ffffff,26)==target
        if rec:
            assert rec==stubs[target]
            assert target==rec["branch_va"]
            if rec["kind"]=="defined_plt":assert rec["target_va"] in CORE
            else:assert site in IMPORTS and (rec["symbol"],target)==IMPORTS[site][1:] and rec["target_va"]==0
            raw[target]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[target]=rec
            value=rec["target_va"] if rec["kind"]=="defined_plt" else 0x23000000+target
            assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==value
            slots[rec["slot_va"]]=value
        else:assert target in CORE
        edges[site]=target
    for va in sorted(CORE):
        r=rows[va];b=extent(va,r["size"],r["body_sha256"],r["aliases"]);raw[va]=b
        assert [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]==r["words"] and not r["indirect"]
        for e in r["edges"]:
            site=e["site"]
            if site not in FORBIDDEN:branch(va,site,b,e["binding"],e["target"])
    assert set(IMPORTS)<=edges.keys()
    for slot,target in GLOBALS.items():
        rel=relocation(image,slot);assert rel and rel.kind==1025 and rel.addend==0
        sym=image.symbols[rel.symbol];assert sym["section"]!=0 and sym["va"]==target and image.segment(target,8)
        global_proof.append(dict(slot=slot,target=target,symbol=sym["name"],index=rel.symbol))
        slots[slot]=target
    # Validate each actual global ADRP/LDR pair, not nearby candidate pairs.
    for va,sites in ((0x1400fd0,(0x1401114,0x1401124,0x1401130,0x1401140,0x1401150,0x1401160)),(0x1401178,(0x140119c,0x14011ac)),(A,(0x1401b00,)),(F,(0x1401cbc,))):
        for site in sites:
            aw,lw=struct.unpack_from("<II",raw[va],site-va)
            assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0xf9400000
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((site)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert slot in GLOBALS
    for va,site in ((A,0x1401ac0),(F,0x1401ca0)):
        aw,lw=struct.unpack_from("<II",raw[va],site-va)
        assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000001
        imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        assert ((site)&~4095)+(imm<<12)+((lw>>10)&4095)==MUTEX and image.segment(MUTEX,8)
    desc={A:dict(kind=2),F:dict(kind=3),REF:dict(kind=4)}
    rootrows={v:rows[v] for v in desc}
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    for key,kind,count in ((ALLOC,0,398),(FREE,1,203)):
        group=groups[key];assert group["count"]==len(group["members"])==count
        for r in group["members"]:
            va=r["va"];assert va not in desc
            size=64 if kind==0 else 56
            assert r["size"]==size and not r["candidate_relocated_adrp_ldr_references"]
            assert ("ubiservices::allocateMemory<" in r["name"] if kind==0 else r["name"].startswith("ubiservices::ContainerAllocator<") and ">::deallocate(" in r["name"])
            b=extent(va,size,r["body_sha256"],r["aliases"])
            e,=r["edges"];off=48 if kind==0 else 44;assert e["offset"]==off
            rec=e["binding"];assert rec["kind"]=="defined_plt" and rec["target_va"]==(A if kind==0 else REF)
            branch(va,va+off,b,rec,e["target"])
            norm=list(struct.unpack("<"+"I"*(size//4),b));norm[off//4]&=0xfc000000
            d=dict(kind=kind,binding=rec)
            if kind:
                aw,lw=norm[6:8];assert aw&0x9f00001f==0x90000000 and lw&0xffc003ff==0x91000002
                imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                addr=((va+24)&~4095)+(imm<<12)+((lw>>10)&4095);assert image.segment(addr,1)
                d["source_address"]=addr;norm[6]&=0x9f00001f
            assert digest(struct.pack("<"+"I"*len(norm),*norm))==key
            raw[va]=b;desc[va]=d;rootrows[va]=r
    assert len(desc)==604
    return image,desc,rootrows,raw,edges,slots,bindings,global_proof
def fixture(va,d,seed,raw,edges,slots,bindings):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];mode=seed//2;alloc=kind in (0,2)
    size=(0,0,13,9,23,41,3,57)[mode] if alloc else (0,0,13,9,23,41,3,57)[mode]
    align=(8,16,8,16,32,64,4,8)[mode];category=(17,0xffffffff,33,42,0xfffffffb,91,7,0x80000000)[mode];typ=0 if kind==0 else 3+mode
    wide=size+(1<<32 if mode in (1,5) else 0);total=24+align+size
    success=alloc and mode>=3;active=mode>=2;reentrant=mode in (4,6)
    heap=HEAP+(seed%4)*8;ptr=(heap+24+align-1)&-align;header=ptr-24
    g=bytearray((13+i*7+seed)&255 for i in range(32));counter=bytearray((17+i*3+seed)&255 for i in range(80));node=bytearray((29+i*5+seed)&255 for i in range(64));payload=bytearray((seed+i*11)&255 for i in range(256));handle=bytearray((seed+i*19)&255 for i in range(16))
    put(g,0,100+seed);put(g,8,200+seed);put(g,16,1000+seed);put(g,24,COUNTER)
    put(counter,32,3000+seed,4);put(counter,36,int(reentrant),1);put(counter,56,NODE);put(node,16,0);put(node,24,0);put(node,32,category,4);put(node,40,4000+seed)
    if not alloc and active:
        for off,val,n in ((0,heap,8),(8,total,4),(12,align,4),(16,category,4),(20,typ,4)):put(payload,header-HEAP+off,val,n)
    inputptr=ptr if not alloc and active else 0;put(handle,0,inputptr)
    regions={bias+G:bytes(g),COUNTER:bytes(counter),NODE:bytes(node),HEAP:bytes(payload),HANDLE:bytes(handle)}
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
    args=([wide,align,0xabc,category,0xdead,0x1234] if kind==0 else [size,align,typ,category] if kind==2 else [HANDLE,inputptr,0x12345678] if kind==1 else [inputptr] if kind==3 else [HANDLE,4,0xdead,0x3a])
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
            if [uc.reg_read(regs[i]) for i in range(3)]!=args:return fail(("vector_forward",hex(pc),seed))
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
    if "additional_bodies" in d:
        assert kind==1 and len(d["additional_bodies"])==2
        assert all(trace.count(p)==int(active) for p in d["additional_bodies"])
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
    vals=[va,seed,kind,bias,size,wide,align,typ,category,heap,int(success),int(active),int(reentrant),*[x for b in regions.values() for x in b]]
    out=[result,*[x for b in expected.values() for x in b],len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,kind=kind,mode=mode,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual_events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=load_json(a.inspection/"scale-family-evidence.json",INSPECT_SHA);prior=load_json(a.closure/"allocator-closure-evidence.json",CLOSURE_SHA);extra=load_json(a.fde/"allocator-fde-evidence.json",FDE_SHA)
    image,desc,rows,raw,edges,slots,bindings,proof=derive(data,rank,prior,extra)
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"allocator-families-fixtures.txt").open("w") as f:
        f.write("gt403-allocator-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va];assert r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
            if "name" in rows[va]:assert r["name"]==rows[va]["name"]
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=len(raw[va]),body_sha256=digest(raw[va]),model="AllocatorFamiliesModel::"+("AllocateWrapper","DeallocateWrapper","Allocate","Free","FreeReference")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,global_proof=proof,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="bounded zero/truncated zero, failed malloc, ordinary singleton existing-key and reentrant successes; null or live frees, exact original headers and counters, synthetic successful lock/unlock and bounded heap imports; no insertion, erase, invalid alignment, concurrency or real heap")
    (a.out/"allocator-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==604 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
