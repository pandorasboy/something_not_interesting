#!/usr/bin/env python3
"""Read-only store identifiers, standard string and GUID ordering.
Actual AArch64 call closures with initialized COW snapshots, synthetic memcmp
byte difference and C-locale ASCII toupper, no allocation or mutation."""
import argparse,csv,json,pathlib,struct,traceback
import string_release as sr
from string_release import sd,mc,pinned,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,sha,words
from fde_batch import fde_extents
CATALOG=sr.CATALOG
INVENTORY_SHA=sr.INVENTORY_SHA
DELTA=16804452982
LEDGER_SHA="860258025d69167aa02345ea43fc912e94039ff7537fc8fc49f8a17571b6f94c"
SUMMARY_SHA="b503ad5add68c7f8689dfb2f58de7b0e73107c8446b6cd8b98b18de1788cd64a"
EXCLUDED=sr.EXCLUDED
STORE_EQ={0x14d7a9c,0x14d7dfc};STORE_LT={0x14d7ad0,0x14d7e30}
STRING_LESS=0x15765d0;STD_LESS=0x122a274;STD_LT=0x122aff0;STD_COMPARE=0x17c3d4c
GUID_LT=0x14431f8;CASE_COMPARE=0x1443ddc;CONNECTION_LT=0x14c9a28;CONNECTION_LESS=0x159d410
GUID_LESS={0x159673c,0x159bba8,0x15a11e4,0x15ad898}
ROOTS=(STORE_EQ|STORE_LT|{STRING_LESS,STD_LESS,STD_LT},GUID_LESS|{GUID_LT,CASE_COMPARE,CONNECTION_LT,CONNECTION_LESS})
CASES=32
EXPECTED={**{v:{0x1446f6c} for v in STORE_EQ},**{v:{0x144709c} for v in STORE_LT},
 STRING_LESS:{0x144709c},STD_LESS:{STD_LT},STD_LT:{STD_COMPARE},STD_COMPARE:{"memcmp"},
 **{v:{GUID_LT} for v in GUID_LESS},CONNECTION_LESS:{CONNECTION_LT},CONNECTION_LT:{GUID_LT},
 GUID_LT:{CASE_COMPARE},CASE_COMPARE:{sr.PTR,0x151d19c,0x15175c4,"toupper"},
 0x15175c4:{sr.DATA},**sr.EXPECTED}
def read(i):
    current,defined,base,rank=sr.prior.read(i)
    raw=pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));ledger={int(r["elf_va"],16):r for r in rows}
    s=json.loads(pinned(i/"delta"/"verified-delta-summary.json",SUMMARY_SHA))
    assert len(rows)==len(ledger)==40 and set(ledger)==sr.prior.ROOTS|set.union(*sr.ROOTS) and set(ledger)<=defined-base
    assert s["elf_sha256"]==mc.lift.SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA and s["delta_sha256"]==LEDGER_SHA
    assert s["verified_union_count"]==30287 and s["verified_new_roots"]==40 and s["verified_new_native_compiled_cases"]==1280
    assert s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
    assert sum(int(r["native_compiled_cases"]) for r in rows)==1280 and not (base|set(ledger))&EXCLUDED
    assert set.union(*ROOTS)<=defined-base-set(ledger)-EXCLUDED
    return current,defined,base,ledger,rank
def derive(data,current,rank,lane):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for m in rank["bounded_direct_dependencies"]}
    saved.update({m["va"]:m for g in rank["groups"] for m in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert {m["va"] for m in groups["65cbc6b8589bbecbcc5c9663faf2f278d802acd4eaf59bf1aca9acb3c2fcf0fd"]["members"]}==GUID_LESS|{STRING_LESS,STD_LESS,CONNECTION_LESS}
    assert {m["va"] for m in groups["d7a83f001ce0e594e335ec34cabcb73788f3218ab576d00f1f7d0a1840aed52c"]["members"]}==STORE_EQ|STORE_LT|{CONNECTION_LT,0x1443188,0x14b22a0}
    fdes,_=fde_extents(data,text,symbols)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    bodies={};stubs={};raws={};pending=list(sorted(ROOTS[lane]))
    while pending:
        v=pending.pop()
        if v in bodies:continue
        row=current[v]
        if v==STD_COMPARE:
            assert v not in symbols and row["defined_symbol"]=="0" and fdes[v]["size"]==104
            n=104;aliases=[]
        else:
            n,={n for n,_ in symbols[v]};assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
            aliases=sorted(a for _,a in symbols[v])
            assert v+n<=mc.NEXT_START.get(v,v+n)
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5]
        raw=image.file_bytes(v,n)
        b=dict(va=v,name=row["name"],size=n,aliases=aliases,body_sha256=sha(raw),words=words(raw))
        if v==STD_COMPARE:b["fde"]=fdes[v];b["coverage_credit"]=0
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        instr=list(cs.disasm(raw,v));assert len(instr)*4==n
        edges=[];targets=set()
        for x in instr:
            assert x.mnemonic not in ("br","blr","adr","adrp"),(hex(v),x.mnemonic)
            if x.mnemonic not in ("bl","b"):continue
            t=x.operands[0].imm
            if v<=t<v+n:
                assert x.mnemonic=="b";continue
            if v==STD_LT and t==STD_COMPARE:
                assert x.address-v==24 and x.mnemonic=="bl";rec=None;target=t
            else:
                assert t in mc.STUBS,(hex(v),hex(t))
                rec=mc.STUBS[t]
                assert words(image.file_bytes(t,16))==rec["words"] and rec["kind"] in ("defined_plt","import_plt")
                target=rec["target_va"] if rec["kind"]=="defined_plt" else rec["symbol"]
                if isinstance(target,int):assert rec["symbol"] in {a for _,a in symbols[target]}
                else:assert target in {"memcmp","toupper"} and rec["target_va"]==0
                stubs[t]=rec
            assert target in EXPECTED[v],(hex(v),target,EXPECTED[v])
            targets.add(target)
            if isinstance(target,int):pending.append(target)
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        assert targets==EXPECTED[v],(hex(v),targets,EXPECTED[v])
        if v in saved:assert edges==saved[v]["edges"],(hex(v),"rank edge identity")
        b["edges"]=edges;bodies[v]=b;raws[v]=raw
    assert (STD_COMPARE in bodies)==(lane==0)
    return image,bodies,raws,stubs
def upper(c):return c-32 if 97<=c<=122 else c
def fixture(image,bodies,raws,stubs,v,seed,lane):
    bias=0x40000000+((seed&1)<<32);mode=seed//2
    pairs=[(b"",b""),(b"",b"a"),(b"a",b""),(b"a",b"A"),(b"A",b"b"),
      (b"abc",b"abc"),(b"abc",b"ABd"),(b"aba",b"baa"),(b"aaaa",b"aaab"),
      (b"ab12-Z",b"AB12-z"),(b"abc",b"ab"),(b"foo",b"FOOD"),
      (b"zz",b"ZZ"),(b"abcabc",b"ABCABC"),(b"1-2_3",b"1-2_3"),(b"Q",b"q")]
    if lane==0:pairs[12]=(bytes([0xff,0]),bytes([0x80,0]));pairs[13]=(b"a\0b",b"a\0c");pairs[15]=(b"a\0b",b"a\0b")
    a,b=pairs[mode]
    A=0x1100100;B=0x1110100;IA=0x1200100;IB=0x1210100;RA=0x1300100;RB=0x1310100
    pa,pb=RA+24,RB+24
    regions={}
    std=v in {STD_LT,STD_LESS}
    off=16 if v in {CONNECTION_LT,CONNECTION_LESS} else 8 if v in STORE_EQ|STORE_LT|GUID_LESS|{GUID_LT} else 0
    def obj(at,inner):
        q=bytearray((seed+j*17)&255 for j in range(64));struct.pack_into("<Q",q,off,inner);regions[at]=bytes(q)
    def internal(at,ptr):
        q=bytearray((seed+j*5)&255 for j in range(64));struct.pack_into("<Q",q,16,ptr);regions[at]=bytes(q)
    def rep(at,s):regions[at]=struct.pack("<QQiI",len(s),len(s),-1,0)+s+b"\0"
    if std:regions[A]=struct.pack("<Q",pa);regions[B]=struct.pack("<Q",pb)
    else:obj(A,IA);obj(B,IB);internal(IA,pa);internal(IB,pb)
    rep(RA,a);rep(RB,b)
    span=lambda at,n:set(range(at,at+n))
    expected=span(RA,8)|span(RB,8)
    if std:expected|=span(A,8)|span(B,8)
    else:expected|=span(A+off,8)|span(B+off,8)|span(IA+16,8)|span(IB+16,8)
    args=[0x1500100,A,B] if v in GUID_LESS|{STRING_LESS,STD_LESS,CONNECTION_LESS} else [A,B]
    diff=next((x-y for x,y in zip(a,b) if x!=y),0)
    plan=[("memcmp",[pa,pb,min(len(a),len(b))],diff)]
    c=diff if diff else len(a)-len(b)
    op=0 if v in STORE_EQ else 1
    if lane==1:
        op=3 if v==CASE_COMPARE else 2
        # Exact byte equality short circuit. Otherwise execute the original
        # comparison loop on terminated ASCII; the left terminator is tested
        # before the next iteration and the right terminator is read as needed.
        c=0
        if a!=b:
            aa=a+b"\0";bb=b+b"\0";j=0
            while True:
                expected.add(pa+j);expected.add(pb+j)
                x,y=aa[j],bb[j]
                plan.extend([("toupper",[x],upper(x)),("toupper",[y],upper(y))])
                c=upper(x)-upper(y)
                if c:break
                j+=1
                expected.add(pa+j)
                if aa[j]==0:
                    expected.add(pb+j)
                    if bb[j]:
                        plan.append(("toupper",[bb[j]],upper(bb[j])));c=-upper(bb[j])
                    break
    want=int(c==0) if op==0 else c&0xffffffff if op==3 else int(c<0)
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
            if rec is None:todo.append(e["target"]);continue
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
    initial=[0x1234567800000000+seed*32+i for i in range(30)]+[stop];initial[:len(args)]=args
    for reg,val in zip(regs,initial):u.reg_write(reg,val)
    u.reg_write(ac.UC_ARM64_REG_SP,sp);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    for j in range(32):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{j}"),(j+1)*0x100000001+seed)
    reads=set();slot_reads=set();stack=set();trace=[];events=[]
    def access(uc,typ,at,n,value,_):
        p=span(at,n)
        if sp-4096<=at<at+n<=sp:
            if typ==UC_MEM_WRITE:stack.update(p)
            else:assert p<=stack,("uninitialized stack",at,n)
        elif typ!=UC_MEM_WRITE and p<=slotbytes:slot_reads.update(p)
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
            assert lr-4 in code and code[lr-4][0] in {sr.TRAIT_COMPARE,STD_COMPARE,CASE_COMPARE} and code[lr-4][1].mnemonic=="bl" and code[lr-4][1].operands[0].imm==t
            if name=="toupper":assert len(argv)==1 and 0<=argv[0]<128 and ret==upper(argv[0])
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
    assert slot_reads==visited_slots
    for at,p in slots.items():assert bytes(u.mem_read(bias+at,8))==struct.pack("<Q",bias+p)
    for at,s in regions.items():
        assert bytes(u.mem_read(at-16,len(s)+32))==bytes([0xa5])*16+s+bytes([0x5a])*16
    vals=[v,seed,op,len(a),*a,len(b),*b,result]
    return vals,dict(seed=seed,inputs=vals[:-1],result=[result],trace=trace,reads=sorted(reads),slot_reads=sorted(x-bias for x in slot_reads),events=events)
def metadata(v,lane):
    model="IdentifierOrderingModel::Compare"
    objects=["initialized_disjoint_string_snapshots","original_comparison_and_exact_wrapper_closure","bounded_readonly_cow_representation"]
    if v in {STD_LESS,STD_LT}:objects.append("original_nonexported_std_string_compare_fde")
    if lane==1:objects.append("terminated_ascii_casefold_after_exact_equality")
    callbacks=["synthetic_memcmp_byte_difference"]+(["synthetic_ascii_toupper"] if lane==1 else [])
    return dict(elf_va=f"{v:08x}",model=model,native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(sorted(callbacks),separators=(",",":")))
def generate(i,out,lane):
    current,defined,base,ledger,rank=read(i);image,bodies,raws,stubs=derive((i/"libgrowtopia.so").read_bytes(),current,rank,lane)
    out.mkdir();models=[];rejected=[]
    with (out/"identifier_ordering_fixtures.txt").open("w") as f:
        f.write("gt403-identifier-ordering-v1\n")
        for v in sorted(ROOTS[lane]):
            try:cases=[fixture(image,bodies,raws,stubs,v,s,lane) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(dict(va=v,model=metadata(v,lane)["model"],descriptor=bodies[v],native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,lane=lane,models=models,bodies=[bodies[v] for v in sorted(bodies)],rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (out/"identifier_ordering_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={CASES*len(models)} rejected={len(rejected)}",flush=True)
    assert len(models)==len(ROOTS[lane]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--lane",required=True,type=int,choices=(0,1));a=p.parse_args();generate(a.inputs,a.out,a.lane)
