#!/usr/bin/env python3
"""Case-sensitive string relations and trivial owned-pointer release.
Bounded initialized disjoint COW storage; exact native calls; explicit
synthetic memcmp/strlen and free, no allocation or object-lifetime claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import cache_key_equality as prior
import renderer_bucket_curve as runner
from cache_key_equality import sd,mc,pinned,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,sha,words
CATALOG=prior.CATALOG
INVENTORY_SHA=prior.INVENTORY_SHA
DELTA=16803152506
LEDGER_SHA="8a542d3ab0051f8cd0061858b50c345bdf56dbdb55597555daec9b794a29fca3"
SUMMARY_SHA="119f12e05a1e2156b53bf1f8de2882247fd9f79ac178aae6634d7ca5a4fef6c3"
STRING_ROOTS=(0x1446f6c,0x1447058,0x144709c,0x14470e0,0x1447124,0x1447168)
STD_ROOTS=(0x151d19c,0x151db84,0x151dbb4,0x151dbe0,0x151dc10,0x151dc40)
COMPARE=0x15696ec;CCOMPARE=0x156ac90;CSTD=0x151db24;CSTR=0x1446ec4;REVERSED=0x1447490
PTR=0x151d184;SIZE=0x151221c;DATA=0x155e984;REP=0x155e70c;CONST_DATA=0x151da6c
MIN=0x15bf764;LENGTH_COMPARE=0x15bf79c;TRAIT_COMPARE=0x122679c;TRAIT_LENGTH=0x140640c
STRING=set(STRING_ROOTS)|set(STD_ROOTS)|{COMPARE,CCOMPARE,CSTD,CSTR,REVERSED}
RELEASE={0xa1617c,0xa17218,0xd666dc,0xf0ede0}
ROOTS=(STRING,RELEASE)
CASES=32
EXCLUDED={0x1777564,0x177758c}
EXPECTED={
 **{v:{PTR,child} for v,child in zip(STRING_ROOTS,STD_ROOTS)},
 **{v:{COMPARE} for v in STD_ROOTS if v!=STD_ROOTS[1]},STD_ROOTS[1]:{STD_ROOTS[0]},
 CSTR:{PTR,CSTD},REVERSED:{CSTR},CSTD:{CCOMPARE},
 COMPARE:{SIZE,MIN,DATA,CONST_DATA,TRAIT_COMPARE,LENGTH_COMPARE},
 CCOMPARE:{SIZE,TRAIT_LENGTH,MIN,DATA,TRAIT_COMPARE,LENGTH_COMPARE},
 PTR:set(),SIZE:{REP},REP:{DATA},DATA:set(),CONST_DATA:{DATA},MIN:set(),LENGTH_COMPARE:set(),
 TRAIT_COMPARE:{"memcmp"},TRAIT_LENGTH:{"strlen"}
}
def read(i):
    current,defined,base,rank=prior.read(i)
    raw=pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    s=json.loads(pinned(i/"delta"/"verified-delta-summary.json",SUMMARY_SHA))
    assert len(rows)==len(ledger)==19 and set(ledger)==prior.ROOTS and set(ledger)<=defined-base
    assert s["elf_sha256"]==mc.lift.SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA and s["delta_sha256"]==LEDGER_SHA
    assert s["verified_union_count"]==30266 and s["verified_new_roots"]==19 and s["verified_new_native_compiled_cases"]==608
    assert s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
    assert sum(int(r["native_compiled_cases"]) for r in rows)==608 and not (base|set(ledger))&EXCLUDED
    assert set.union(*ROOTS)<=defined-base-set(ledger)-EXCLUDED
    return current,defined,base,ledger,rank
def derive(data,current,rank,lane):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for m in rank["bounded_direct_dependencies"]}
    saved.update({m["va"]:m for g in rank["groups"] for m in g["members"]})
    def group(h,roots,size):
        g,=[g for g in rank["groups"] if g["skeleton_sha256"]==h]
        assert g["size"]==size and {m["va"] for m in g["members"]}==roots
    if lane==0:
        group("2cb7951cfc11d22a1c21f2c028aea97cba039f7466eabee15754f4a526e52859",set(STRING_ROOTS),68)
    else:
        group("fedc3fe8d936e8fafc5da61a0bdfbcc4be78e2e1ae0e51f07fc14cd2ff1b582b",RELEASE,16)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    bodies={};stubs={};raws={};pending=list(sorted(ROOTS[lane]))
    expected=EXPECTED if lane==0 else {**{v:{sd.DELETE} for v in RELEASE},sd.DELETE:{"free"}}
    while pending:
        v=pending.pop()
        if v in bodies:continue
        row=current[v];n,={n for n,_ in symbols[v]};assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
        assert 4<=n<=200 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n)
        b=dict(va=v,name=row["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw))
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        instr=list(cs.disasm(raw,v));assert len(instr)*4==n
        if lane==1 and v in RELEASE:
            assert len(raw)==16 and struct.unpack("<4I",raw)[:2]==(0xf9400800,0xb4000040) and struct.unpack_from("<I",raw,12)[0]==0xd65f03c0
        if v==sd.DELETE:assert sha(raw)==sd.DELETE_SHA
        edges=[];targets=set()
        for x in instr:
            assert x.mnemonic not in ("br","blr","adr","adrp"),(hex(v),x.mnemonic)
            if x.mnemonic not in ("bl","b"):continue
            t=x.operands[0].imm
            if v<=t<v+n:
                assert x.mnemonic=="b";continue
            assert t in mc.STUBS,(hex(v),hex(t))
            rec=mc.STUBS[t]
            assert words(image.file_bytes(t,16))==rec["words"] and rec["kind"] in ("defined_plt","import_plt")
            target=rec["target_va"] if rec["kind"]=="defined_plt" else rec["symbol"]
            assert target in expected[v],(hex(v),rec)
            targets.add(target)
            if isinstance(target,int):
                assert rec["symbol"] in {a for _,a in symbols[target]};pending.append(target)
            else:assert target in {"strlen","memcmp","free"} and rec["target_va"]==0
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
            stubs[t]=rec
        assert targets==expected[v],(hex(v),targets,expected[v])
        if v in saved:assert edges==saved[v]["edges"],(hex(v),"rank edge identity")
        b["edges"]=edges;bodies[v]=b;raws[v]=raw
    assert set(bodies)==set(expected)
    return image,bodies,raws,stubs
def operation(v):
    if v in STRING_ROOTS:return STRING_ROOTS.index(v)
    if v in STD_ROOTS:return STD_ROOTS.index(v)
    return 6 if v in {COMPARE,CCOMPARE} else 0
def fixture_string(image,bodies,raws,stubs,v,seed):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;op=operation(v)
    pairs=[(b"",b""),(b"",b"a"),(b"a",b""),(b"a",b"A"),(b"A",b"b"),
      (b"abc",b"abc"),(b"abc",b"abd"),(b"aba",b"baa"),(b"aaaa",b"aaab"),
      (b"ab12-Z",b"ab12-Z"),(b"abc",b"ab"),(b"foo",b"food"),
      (bytes([0xff,0]),bytes([0x80,0])),(b"a\0b",b"a\0c"),(b"a\0b",b"a\0b"),(b"\x80",b"\x81")]
    a,b=pairs[mode];cstyle=v in {CCOMPARE,CSTD,CSTR,REVERSED}
    if cstyle:b=b.replace(b"\0",b"\x7f")
    A=0x1100100;B=0x1110100;IA=0x1200100;IB=0x1210100;RA=0x1300100;RB=0x1310100
    pa,pb=RA+24,(RB if cstyle else RB+24)
    regions={}
    def obj(at,inner):
        q=bytearray((seed+j*17)&255 for j in range(64));struct.pack_into("<Q",q,0,inner);regions[at]=bytes(q)
    def internal(at,ptr):
        q=bytearray((seed+j*5)&255 for j in range(64));struct.pack_into("<Q",q,16,ptr);regions[at]=bytes(q)
    def rep(at,s):regions[at]=struct.pack("<QQiI",len(s),len(s),-1,0)+s+b"\0"
    obj(A,IA);internal(IA,pa);rep(RA,a)
    if cstyle:regions[RB]=b+b"\0"
    else:obj(B,IB);internal(IB,pb);rep(RB,b)
    span=lambda at,n:set(range(at,at+n))
    expected=span(IA+16,8)|span(RA,8)
    if not cstyle:expected|=span(IB+16,8)|span(RB,8)
    if v in STRING_ROOTS:expected|=span(A,8)|span(B,8);args=[A,B]
    elif v==CSTR:expected|=span(A,8);args=[A,pb]
    elif v==REVERSED:expected|=span(A,8);args=[pb,A]
    else:args=[IA+16,pb if cstyle else IB+16]
    diff=next((x-y for x,y in zip(a,b) if x!=y),0)
    plan=([("strlen",[pb],len(b))] if cstyle else [])+[("memcmp",[pa,pb,min(len(a),len(b))],diff)]
    c=diff if diff else len(a)-len(b)
    want=([int(c==0),int(c!=0),int(c<0),int(c<=0),int(c>0),int(c>=0),c&0xffffffff])[op]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    code={};slots={};bindings={};endpoints={}
    # Include only the independently proved reachable closure of this root.
    active=set();todo=[v]
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            rec=e["binding"]
            if rec["target_va"]:todo.append(rec["target_va"])
            bindings[rec["branch_va"]]=rec
    def addcode(at,blob):
        put(bias+at,blob)
        for x in cs.disasm(blob,at):
            assert x.address not in code;code[x.address]=(at,x)
    for t in sorted(active):addcode(t,raws[t])
    for t,rec in sorted(bindings.items()):
        addcode(t,image.file_bytes(t,16))
        q=rec["target_va"]
        if not q:
            q=0x23000000+t;assert image.segment(q,4) is None
            addcode(q,struct.pack("<I",0xd65f03c0));endpoints[q]=rec
        slots[rec["slot_va"]]=q;put(bias+rec["slot_va"],struct.pack("<Q",bias+q))
    slotbytes={bias+x+j for x in slots for j in range(8)}
    for at,s in regions.items():put(at-16,bytes([0xa5])*16+s+bytes([0x5a])*16)
    sp=0x710000;stop=0x600000;put(sp-4096,bytes([0x69])*4096)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[0x1234567800000000+seed*32+i for i in range(30)]+[stop];initial[:2]=args
    for reg,val in zip(regs,initial):u.reg_write(reg,val)
    u.reg_write(ac.UC_ARM64_REG_SP,sp);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    for j in range(32):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{j}"),(j+1)*0x100000001+seed)
    reads=set();sr=set();stack=set();trace=[];events=[]
    def access(uc,typ,at,n,value,_):
        p=span(at,n)
        if sp-4096<=at<at+n<=sp:
            if typ==UC_MEM_WRITE:stack.update(p)
            else:assert p<=stack,("uninitialized stack",at,n)
        elif typ!=UC_MEM_WRITE and p<=slotbytes:sr.update(p)
        else:
            assert typ!=UC_MEM_WRITE and p<=expected,("unexpected data access",hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias),hex(at),n,typ)
            reads.update(p)
    def step(uc,at,n,_):
        pc=at-bias;assert n==4 and pc in code,("unexpected PC",hex(pc))
        if pc in endpoints:
            rec=endpoints[pc];t=rec["branch_va"]
            assert len(events)<len(plan)
            name,argv,ret=plan[len(events)]
            assert rec["symbol"]==name and [uc.reg_read(regs[j]) for j in range(len(argv))]==argv
            assert uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rec["slot_va"] and uc.reg_read(ac.UC_ARM64_REG_X17)==at and trace[-4:]==list(range(t,t+16,4))
            lr=uc.reg_read(ac.UC_ARM64_REG_LR)-bias
            assert lr-4 in code and code[lr-4][0] in {TRAIT_COMPARE,TRAIT_LENGTH} and code[lr-4][1].mnemonic=="bl" and code[lr-4][1].operands[0].imm==t
            if name=="strlen":assert argv==[pb] and bytes(uc.mem_read(pb,len(b)+1))==b+b"\0" and ret==len(b)
            else:
                assert name=="memcmp" and argv==[pa,pb,min(len(a),len(b))]
                n=argv[2];assert bytes(uc.mem_read(pa,n))==a[:n] and bytes(uc.mem_read(pb,n))==b[:n]
                assert ret==next((x-y for x,y in zip(a,b) if x!=y),0)
            uc.reg_write(ac.UC_ARM64_REG_X0,ret&0xffffffff);events.append([name,argv,ret,lr])
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,stop,count=50000)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert all(u.reg_read(regs[j])==initial[j] for j in range(19,31))
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&((1<<64)-1)==(j+1)*0x100000001+seed for j in range(8,16))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    result=u.reg_read(ac.UC_ARM64_REG_X0)&0xffffffff
    assert result==want and reads==expected and len(events)==len(plan),(hex(v),seed,result,want,sorted(reads^expected),len(events),len(plan))
    links=[stop-bias]
    for pc,nxt in zip(trace,trace[1:]+[stop-bias]):
        owner,x=code[pc];m=x.mnemonic
        if m in ("b","bl"):
            assert nxt==x.operands[0].imm
            if m=="bl":links.append(pc+4)
        elif m=="ret":assert links and nxt==links.pop()
        elif m=="br":assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        elif m.startswith("b.") or m in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,x.operands[-1].imm)
        else:assert nxt==pc+4
    assert not links
    visited_slots={bias+rec["slot_va"]+j for t,rec in bindings.items() if t in trace for j in range(8)}
    assert sr==visited_slots
    for at,p in slots.items():assert bytes(u.mem_read(bias+at,8))==struct.pack("<Q",bias+p)
    for at,s in regions.items():
        assert bytes(u.mem_read(at-16,len(s)+32))==bytes([0xa5])*16+s+bytes([0x5a])*16
    vals=[v,seed,op,len(a),*a,len(b),*b,result]
    return vals,dict(seed=seed,inputs=vals[:-1],result=[result],trace=trace,reads=sorted(reads),slot_reads=sorted(x-bias for x in sr),events=events)
def fixture_release(image,bodies,raws,stubs,v,seed):
    bias=0x40000000+((seed&1)<<32);obj=runner.OBJ;p=0x1400100+((seed//2)%8)*0x1000 if (seed//2)&1 else 0
    q=bytearray((seed+j*19)&255 for j in range(64));sd.put(q,16,p,8)
    regions={obj:bytes(q)};closure={};slots={};bindings={};endpoints={};plan=[]
    if p:
        regions[p]=bytes((j*11+seed)&255 for j in range(32))
        for t,rec in sorted(stubs.items()):
            # Only this root's delete and the exact free PLT are in the closure.
            if t not in {bodies[v]["edges"][0]["target"],bodies[sd.DELETE]["edges"][0]["target"]}:continue
            target=rec["target_va"]
            if not target:target=0x21000000+t;endpoints[target]=rec
            closure[t]=image.file_bytes(t,16);slots[rec["slot_va"]]=target;bindings[t]=rec
        closure[sd.DELETE]=raws[sd.DELETE]
        plan=[("free",0x600000-bias,p,0)]
    else:
        # Keep the original root's branch target mapped but not reachable;
        # the guarded runner requires every configured slot to be read.
        assert not plan
    result,events,e=runner.replay(image,v,raws[v],seed,regions,sd.span(obj+16,8),set(),closure,slots,bindings,endpoints,plan)
    assert result==regions and [ev["argument"] for ev in events]==([p] if p else [])
    vals=[v,seed,p,len(events),*[ev["argument"] for ev in events]]
    return vals,dict(seed=seed,inputs=vals[:3],result=vals[3:],events=events,**e)
def fixture(image,bodies,raws,stubs,v,seed,lane):
    return (fixture_string if lane==0 else fixture_release)(image,bodies,raws,stubs,v,seed)
def metadata(v,lane):
    if lane==0:
        model="BoundedStringRelationsModel::Compare"
        objects=["initialized_disjoint_cow_string_snapshots","original_length_minimum_and_compare_closure","bounded_unsigned_byte_lexical_order_no_mutation"]
        callbacks=["synthetic_memcmp_byte_difference"]
        if v in {CCOMPARE,CSTD,CSTR,REVERSED}:callbacks.append("synthetic_strlen")
    else:
        model="OwnedPointerReleaseModel::Dispose";objects=["initialized_owned_pointer_at_0x10","original_delete_wrapper","ordered_synthetic_free_no_lifetime"];callbacks=["synthetic_free"]
    return dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))
def generate(i,out,lane):
    current,defined,base,ledger,rank=read(i);image,bodies,raws,stubs=derive((i/"libgrowtopia.so").read_bytes(),current,rank,lane)
    out.mkdir();models=[];rejected=[]
    with (out/"string_release_fixtures.txt").open("w") as f:
        f.write("gt403-string-release-v1\n")
        for v in sorted(ROOTS[lane]):
            try:cases=[fixture(image,bodies,raws,stubs,v,s,lane) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(dict(va=v,model=metadata(v,lane)["model"],descriptor=bodies[v],native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,lane=lane,models=models,bodies=[bodies[v] for v in sorted(bodies)],rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (out/"string_release_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={CASES*len(models)} rejected={len(rejected)}",flush=True)
    assert len(models)==len(ROOTS[lane]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--lane",required=True,type=int,choices=(0,1));a=p.parse_args();generate(a.inputs,a.out,a.lane)
