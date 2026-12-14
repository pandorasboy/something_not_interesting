#!/usr/bin/env python3
"""Cache-entry, challenge-key, GUID and String equality.
Original AArch64 call closure; bounded initialized ASCII COW snapshots with
already-leaked representation (-1), no allocation or mutation. Only strlen
and C-locale ASCII toupper are synthetic import results."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
CATALOG=16802044176
INVENTORY_SHA="0943ebe6a0a56837e9d1c42432523e480d5edf6d83ae31f999524e795414a19d"
SUMMARY_SHA="bc52c6b0ef095a38a3390a072d3b61500f18496e42d44b63bf3aca48519f288c"
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUP="4b7477d71b1ffe457aa57d6a08f7266531be9e1f6f114efd2d1806652052339d"
WRAPPERS={0x1691720,0x1691748,0x1691770,0x1691798,0x16917c0,0x16917e8,0x1691b80,0x1691f18,0x16922b0,0x1692648,0x1692718,0x1692788,0x16949dc,0x1697c54}
PARAMS={0x146913c,0x146cba0,0x146d258}
GUID=0x1443188
STRING=0x1446bd8
ROOTS=WRAPPERS|PARAMS|{GUID,STRING}
LEN=0x1445744;FIND=0x14464f8;UTF8=0x1445654;SEARCH=0x1446528
PTR=0x151d184;LENGTH=0x151d398;CSTR=0x151223c;SIZE=0x151221c
DATA=0x155e984;REP=0x155e70c;INDEX=0x151238c8;CONST_INDEX=0x15175c4
LEAK=0x1566b4c;IS_LEAKED=0x15b5be4;HARD=0x15bdac8
CASES=32
EXPECTED={
 GUID:{STRING},STRING:{LEN,FIND},LEN:{PTR,LENGTH},FIND:{UTF8,SEARCH},
 UTF8:{PTR,CSTR},SEARCH:{PTR,SIZE,INDEX,CONST_INDEX,"strlen","toupper"},
 PTR:set(),LENGTH:{REP},CSTR:{DATA},SIZE:{REP},DATA:set(),REP:{DATA},
 INDEX:{LEAK,DATA},CONST_INDEX:{DATA},LEAK:{REP,IS_LEAKED,HARD},IS_LEAKED:set(),
 **{v:{GUID} for v in PARAMS},
 **{v:{GUID} for v in WRAPPERS-{0x1691748,0x1691770,0x1692648}},
 0x1691748:{0x146d258},0x1691770:{0x146cba0},0x1692648:{0x146913c}
}
def sha(b):return hashlib.sha256(b).hexdigest()
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def read(i):
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(i/"catalog"/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA))
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert s["elf_sha256"]==mc.lift.SHA and s["unique_modeled_dynamic_starts"]==30247 and s["defined_dynamic_starts"]==48120
    assert len(defined)==48120 and len(base)==30247 and ROOTS<=defined-base
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    assert rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0 and rank["source_catalog_artifact"]==16748304170 and rank["source_delta_artifact"]==16749727666
    return current,defined,base,rank
def derive(data,current,rank):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for m in rank["bounded_direct_dependencies"]}
    saved.update({m["va"]:m for g in rank["groups"] for m in g["members"]})
    group,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert group["size"]==40 and group["count"]==16 and {m["va"] for m in group["members"]}==WRAPPERS|{0x14c77f4,0x1544f58}
    assert ROOTS<=saved.keys()
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    bodies={};stubs={};raws={};pending=list(sorted(ROOTS))
    while pending:
        v=pending.pop()
        if v in bodies:continue
        row=current[v];n,={n for n,_ in symbols[v]};assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n);assert raw is not None
        b=dict(va=v,name=row["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw))
        if v in saved:
            assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        instr=list(cs.disasm(raw,v));assert len(instr)*4==n
        edges=[];targets=set()
        for x in instr:
            assert x.mnemonic not in ("br","blr") and x.mnemonic not in ("adr","adrp"),(hex(v),x.mnemonic)
            if x.mnemonic not in ("bl","b"):continue
            t=x.operands[0].imm
            if v<=t<v+n:
                assert x.mnemonic=="b";continue
            assert t in mc.STUBS,(hex(v),hex(t))
            rec=mc.STUBS[t]
            assert words(image.file_bytes(t,16))==rec["words"]
            assert rec["kind"] in ("defined_plt","import_plt")
            target=rec["target_va"] if rec["kind"]=="defined_plt" else rec["symbol"]
            assert target in EXPECTED[v],(hex(v),rec)
            targets.add(target)
            if isinstance(target,int):
                assert rec["symbol"] in {a for _,a in symbols[target]}
                if target!=HARD:pending.append(target)
            else:assert target in {"strlen","toupper"} and rec["target_va"]==0
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
            stubs[t]=rec
        if v==SEARCH:
            assert targets in (EXPECTED[v]-{INDEX},EXPECTED[v]-{CONST_INDEX})
        else:assert targets==EXPECTED[v],(hex(v),targets,EXPECTED[v])
        if v in saved:assert edges==saved[v]["edges"],(hex(v),"rank edge identity")
        b["edges"]=edges;bodies[v]=b;raws[v]=raw
    assert HARD not in bodies
    assert set(bodies)==set(EXPECTED)-({CONST_INDEX} if INDEX in bodies else {INDEX,LEAK,IS_LEAKED})
    return image,bodies,raws,stubs
def kind(v):
    if v==STRING:return 0
    if v in PARAMS or v in {0x1691748,0x1691770,0x1692648}:return 2
    return 1
def fixture(image,bodies,raws,stubs,v,seed):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;k=kind(v)
    # Unequal lengths, empty, equal ASCII case-folding, first/middle/last
    # mismatches, repetitive prefixes, length-one and nonletter bytes.
    pairs=[(b"",b""),(b"",b"a"),(b"a",b""),(b"a",b"A"),(b"A",b"b"),
      (b"abc",b"ABC"),(b"abc",b"ABd"),(b"aba",b"baa"),(b"aaaa",b"aaab"),
      (b"ab12-Z",b"AB12-z"),(b"ab12-Z",b"AB12-y"),(b"foo",b"FOOD"),
      (b"XYXYXY",b"yxyxyx"),(b"abcabc",b"ABCABC"),(b"1-2_3",b"1-2_3"),(b"Q",b"q")]
    a,b=pairs[mode];tag1=(0xabcdef00+mode)&0xffffffff;tag2=tag1 if mode%3 else tag1^0x80000000
    A=0x1100100;B=0x1110100;IA=0x1200100;IB=0x1210100;RA=0x1300100;RB=0x1310100
    pa,pb=RA+24,RB+24;off=0 if k==0 else 8
    regions={}
    def obj(at,inner,tag):
        q=bytearray((seed+j*17)&255 for j in range(64));struct.pack_into("<Q",q,off,inner);struct.pack_into("<I",q,16,tag);regions[at]=bytes(q)
    def internal(at,ptr):
        q=bytearray((seed+j*5)&255 for j in range(64));struct.pack_into("<Q",q,16,ptr);regions[at]=bytes(q)
    def rep(at,s):regions[at]=struct.pack("<QQiI",len(s),len(s),-1,0)+s+b"\0"
    obj(A,IA,tag1);obj(B,IB,tag2);internal(IA,pa);internal(IB,pb);rep(RA,a);rep(RB,b)
    span=lambda at,n:set(range(at,at+n))
    expected=span(A+off,8)|span(B+off,8)|span(IA+16,8)|span(IB+16,8)|span(RA,8)|span(RB,8)
    plan=[];match=len(a)==len(b) and not a
    def upper(c):return c-32 if 97<=c<=122 else c
    if len(a)==len(b) and a:
        plan.append(("strlen",pb,len(b)))
        if INDEX in bodies:expected|=span(RA+16,4)
        match=False
        for i in range(len(a)):
            expected.add(pa+i);expected.add(pb)
            plan.extend([("toupper",a[i],upper(a[i])),("toupper",b[0],upper(b[0]))])
            if upper(a[i])!=upper(b[0]):continue
            equal=True
            for j in range(1,len(b)):
                if len(a)<i+j:equal=False;break
                lhs=(a+b"\0")[i+j];rhs=b[j]
                expected.add(pa+i+j);expected.add(pb+j)
                plan.extend([("toupper",lhs,upper(lhs)),("toupper",rhs,upper(rhs))])
                if upper(lhs)!=upper(rhs):equal=False;break
            if equal:match=True;break
    if k==2 and match:
        expected|=span(A+16,4)|span(B+16,4);match=tag1==tag2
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
            if rec["target_va"] and rec["target_va"]!=HARD:todo.append(rec["target_va"])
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
    initial=[0x1234567800000000+seed*32+i for i in range(30)]+[stop];initial[:2]=[A,B]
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
            name,arg,ret=plan[len(events)]
            assert rec["symbol"]==name and uc.reg_read(ac.UC_ARM64_REG_X0)==arg
            assert uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rec["slot_va"] and uc.reg_read(ac.UC_ARM64_REG_X17)==at and trace[-4:]==list(range(t,t+16,4))
            lr=uc.reg_read(ac.UC_ARM64_REG_LR)-bias
            assert lr-4 in code and code[lr-4][0]==SEARCH and code[lr-4][1].mnemonic=="bl" and code[lr-4][1].operands[0].imm==t
            if name=="strlen":assert arg==pb and bytes(uc.mem_read(pb,len(b)+1))==b+b"\0" and ret==len(b)
            else:assert name=="toupper" and 0<=arg<128 and ret==upper(arg)
            uc.reg_write(ac.UC_ARM64_REG_X0,ret);events.append([name,arg,ret,lr])
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,stop,count=50000)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert all(u.reg_read(regs[j])==initial[j] for j in range(19,31))
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&((1<<64)-1)==(j+1)*0x100000001+seed for j in range(8,16))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    result=u.reg_read(ac.UC_ARM64_REG_X0)&0xff
    assert result==int(match) and reads==expected and len(events)==len(plan),(hex(v),seed,result,match,sorted(reads^expected),len(events),len(plan))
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
    assert not links and HARD not in trace
    visited_slots={bias+rec["slot_va"]+j for t,rec in bindings.items() if t in trace for j in range(8)}
    assert sr==visited_slots
    for at,p in slots.items():assert bytes(u.mem_read(bias+at,8))==struct.pack("<Q",bias+p)
    for at,s in regions.items():
        assert bytes(u.mem_read(at-16,len(s)+32))==bytes([0xa5])*16+s+bytes([0x5a])*16
    vals=[v,seed,k,tag1,tag2,len(a),*a,len(b),*b,result]
    return vals,dict(seed=seed,inputs=vals[:-1],result=[result],trace=trace,reads=sorted(reads),slot_reads=sorted(x-bias for x in sr),events=events)
def metadata(v):
    k=kind(v)
    objects=["initialized_ascii_nonembedded_nul_cow_strings","original_casefold_search_and_length_closure","already_leaked_representation_no_mutation"]
    if k:objects.append("guid_string_at_0x8")
    if k==2:objects.append("short_circuit_u32_key_at_0x10")
    return dict(elf_va=f"{v:08x}",model="CacheKeyEqualityModel::Equal",native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(["synthetic_ascii_toupper","synthetic_strlen"],separators=(",",":")))
def generate(i,out):
    current,defined,base,rank=read(i);image,bodies,raws,stubs=derive((i/"libgrowtopia.so").read_bytes(),current,rank)
    out.mkdir();models=[];rejected=[]
    with (out/"cache_key_equality_fixtures.txt").open("w") as f:
        f.write("gt403-cache-key-equality-v1\n")
        for v in sorted(ROOTS):
            try:cases=[fixture(image,bodies,raws,stubs,v,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(dict(va=v,model=metadata(v)["model"],descriptor=bodies[v],native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16749673188,coverage_credit=0,models=models,bodies=[bodies[v] for v in sorted(bodies)],rejected=rejected,excluded_other_group_roots=[0x14c77f4,0x1544f58],native_cases=len(models)*CASES,domain=__doc__)
    (out/"cache_key_equality_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={CASES*len(models)} rejected={len(rejected)}",flush=True)
    assert len(models)==len(ROOTS) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
