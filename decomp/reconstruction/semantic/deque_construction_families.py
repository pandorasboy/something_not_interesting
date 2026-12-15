#!/usr/bin/env python3
"""Notification deque copy/move construction with actual typed constructors.
Original placement new, iterator traversal, primary vptr stores, GUID/String
SmartPtr copy and uncontended atomic increment. Disjoint initialized source
and uninitialized destination storage. No unwind, allocation, live service,
terminal disposal, concurrent mutation or arbitrary class ABI claim."""
import argparse,csv,json,pathlib,struct,traceback
import deque_ownership_families as prior
import refcounted_base_destructors as rb
from string_map_equality import sd,mc,pinned,sha,words,Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16846614156
PARENT_SHA="89ec61fe1f816b393575b55e9dab680637ec2cc8ffa25fd9900ca4042ee28051"
PARENT_SUMMARY="0f6e33ec6bfceefb3ece759f504393cf95e6f3d458cf50137d3cbc33fa9304fc"
INSPECT=16846173705
INSPECT_SHA="5d08bfb350d23da9c6b47bbcfc3820f18191426524dafc915d3e8027e91ce7d8"
# const copy, mutable copy, move, copy+move, move+copy, traits, allocator,
# EventData copy, member copy, stride, pointer offsets, scalar offsets.
ROWS=(
 (0x1662f18,0x16981ec,0x168d3fc,0x168d5c4,0x168d4b0,0x167d488,0x1606d98,0x1606d58,0x15b4874,40,(24,),()),
 (0x1674220,0x169b430,0x1694498,0x1694660,0x169454c,0x1687af8,0x15bbe24,0x15bbde4,0x14190d8,32,(),(20,)),
 (0x167ebe8,0x169d244,0x1698a9c,0x1698c64,0x1698b50,0x168dd5c,0x15c2080,0x15c2040,0x1512e34,32,(),(20,)),
 (0x168089c,0x169d4d0,0x1699598,0x1699760,0x169964c,0x168f650,0x16072b0,0x1607270,0x15238fc,40,(24,),(20,)),
 (0x1682058,0x169d674,0x1699dbc,0x1699f84,0x1699e70,0x1690940,0x161a288,0x161a248,0x152becc,48,(24,32),(20,)),
 (0x1686284,0x169d9d4,0x169ad6c,0x169af34,0x169ae20,0x1692c94,0x1625678,0x1625638,0x153e910,40,(),(20,24)),
 (0x1688f54,0x169df08,0x169ba28,0x169bbf0,0x169badc,0x1694ce8,0x1606a68,0x1606a28,0x154bbd0,48,(24,32),(20,)),
 (0x1689d24,0x169e0ac,0x169c2a4,0x169c46c,0x169c358,0x1695b04,0x1626f08,0x1626ec8,0x154bcb4,104,(32,48,56,64,72,88),()),
 (0x168b6bc,0x169e250,0x169cac8,0x169cc90,0x169cb7c,0x1696ed4,0x1627304,0x16272c4,0x1555798,48,(24,32),(20,)),
)
GROUPS=("413f966b082b078de5fdca95fadb3ef27622453d96dec3ff4546f04a044d432c","374253ee540edd9ec22a3b7acbcbc137afbeb3b51bbb9f377e2cda041b037125","426287dfb52f49cba79c8b7f9fbb7af0d42a38c266256e36c121cfb9d4ff7bdb","2c6e6edc2ccefd0f69766eb5896054f3936ef620f1d9bfb35db871d10e68fec2","5ff73c746e490e0ed70957e028930bb35c51af8de57b7baaed28589e4af43c71")
REF=0x1406200;CAS=0x140614c;PLACE=0x1226700
CASES=32;BLOCKS=4
MAPS=[0x740100+0x1000*j for j in range(3)]
IT=0x710100;OUT=IT+160;ALLOC=0x720100
PAYLOAD=0x800100;CTRL=[0x900100+j*0x1000 for j in range(6)]
MASK=(1<<64)-1
def span(p,n):return set(range(p,p+n))
def pack(x):return struct.pack("<"+"Q"*len(x),*x)
def unpack(b):return list(struct.unpack("<"+"Q"*(len(b)//8),b))
def read(i):
    # Reuse the earlier pinned catalog/rank inputs and verify the exact
    # successful ledger chain through frontier186g.
    current,base,oldledger,rank,old=prior.read(i)
    raw=pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));ledger={int(r["elf_va"],16):r for r in rows}
    s=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==121 and all(ledger[k]==v for k,v in oldledger.items())
    assert s["verified_union_count"]==30368 and s["delta_sha256"]==PARENT_SHA and s["prior_delta_artifact"]==prior.PARENT and s["prior_delta_sha256"]==prior.PARENT_SHA
    assert sum(int(r["native_compiled_cases"]) for r in rows)==3872
    assert not base&set(ledger) and not prior.jd.EXCLUDED&(base|set(ledger))
    return current,base,ledger,rank,old
def derive(data,current,base,ledger,rank,old,inspection,lane):
    assert sha(data)==mc.lift.SHA==inspection["elf_sha256"] and inspection["coverage_credit"]==0 and len(inspection["bodies"])==243
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    hist={m["va"]:m for g in old["groups"] for m in g["members"]};hist.update({m["va"]:m for m in old["bounded_direct_dependencies"]})
    inspected={m["va"]:m for m in inspection["bodies"]}
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    row=ROWS[lane];roots=row[:9];const,mut,move,cm,mm,trait,allocator,element,member=roots;stride,ptrs,scalars=row[9:]
    kinds={v:k for k,v in enumerate(roots)}
    new={v:k for v,k in kinds.items() if v not in base and v not in ledger}
    assert len(new)==(5 if lane in (1,2,5) else 8)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    proof=rb.Proof(image,text,symbols,old,current)
    types=rb.unique_defined(image,"_ZTI")
    bodies={};raws={};bindings={};calls={};dead=[];vptrs={};visiting=set()
    def exact(v):
        n,={x for x,_ in symbols[v]};r=current[v]
        assert r["defined_symbol"]=="1" and int(r["symbol_extent_bytes"])==n
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n)
        body=dict(va=v,name=r["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw))
        for source in (saved,hist,inspected):
            if v in source:assert all(body[k]==source[v][k] for k in ("name","size","aliases","body_sha256"))
        instr=list(dis.disasm(raw,v));assert len(instr)*4==n
        if v in inspected:assert inspected[v]["asm"]==[[x.address-v,x.mnemonic,x.op_str] for x in instr]
        es=[]
        for x in instr:
            assert x.mnemonic not in ("br","blr","adr")
            if x.mnemonic=="adrp":assert v in (member,REF)
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:assert x.mnemonic=="b";continue
            rec=mc.STUBS[t]
            assert rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
            es.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        for source in (saved,hist):
            if v in source:assert es==source[v]["edges"],(hex(v),"rank edges")
        if v in inspected:assert [{k:e[k] for k in ("offset","target","binding")} for e in es]==inspected[v]["edges"]
        body["edges"]=es;raws[v]=raw
        if v in kinds and kinds[v]<5:
            g=GROUPS[kinds[v]];assert len(groups[g]["members"])==9 and v in {m["va"] for m in groups[g]["members"]}
            ws=[int(w,16) for w in body["words"]]
            for e in es:ws[e["offset"]//4]&=0xfc000000
            assert sha(struct.pack("<"+"I"*len(ws),*ws))==g
        return body,instr
    def point(v,raw,ao):
        aw,lw=struct.unpack_from("<II",raw,ao)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        rec=rb.exact_pointer(image,slot,proof.vt);assert rec and rec["binding"]!="external_symbol_identity"
        sym=rec["symbol"];at=proof.vt[sym]["va"];owner=current[v]["name"].rsplit("::",1)[0].split("(",1)[0]
        # The constructor name's owner ends before the constructor token.
        owner=current[v]["name"].split("(",1)[0].rsplit("::",1)[0]
        assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner
        assert proof.vt[sym]["size"]>=24 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
        rt="_ZTI"+sym[4:];tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tr and tr["binding"]!="external_symbol_identity" and rt in proof.types
        assert struct.unpack_from("<II",raw,ao+8)==(0x91004021,0xf9000001)
        return dict(owner=owner,got=slot,table=at,point=at+16,rtti=rt,relocation=rec,rtti_relocation=tr,load=v+ao+4,store=v+ao+12)
    live={
        const:{44,56,60,72,88,96,104,116},mut:{40,52,56,68,84,92,100,112},
        move:{40,52,64,88},cm:{52,120,132,144,156,180},mm:{52,64,76,104,116,180},
        trait:{32},allocator:{28,44} if lane in (1,2,5) else {40,64},element:{36},
        member:{24} if lane in (1,2,5) else {28,72} if lane==0 else {28,88} if lane==3 else {28,72,96,120,144,168,192} if lane==7 else {28,88,112},
    }
    def visit(v,depth=0):
        if v in bodies:return
        assert depth<=16 and v not in visiting and len(bodies)<100
        assert v in kinds or v in base or v in ledger,(hex(v),"unmodeled dependency")
        body,instr=exact(v);visiting.add(v)
        name=body["name"];assert any(s in name for s in ("std::","__gnu_cxx::","ubiservices::")) or v==PLACE
        if v in (REF,member):
            ao=16 if v==REF else 32 if lane in (1,2,5) else 36
            vptrs[v]=point(v,raws[v],ao)
        if "::_S_buffer_size(" in name:
            assert instr[2].mnemonic=="mov" and instr[2].operands[1].imm==stride
        if ">::operator++()" in name and name.startswith("std::_Deque_iterator<"):
            assert instr[5].mnemonic=="add" and instr[5].operands[2].imm==stride
        es={e["offset"]:e["binding"] for e in body["edges"]}
        active=live.get(v,set(es));assert active<=set(es)
        for off,rec in es.items():
            t=rec["target_va"];site=v+off
            if off not in active:
                # The exact original exceptional cleanup sites remain in the
                # descriptor but must never execute in normal-return replay.
                dead.append(site);continue
            calls[site]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            visit(t,depth+1)
        bodies[v]=body;visiting.remove(v)
    for v in roots:visit(v)
    assert proof.path(vptrs[member]["rtti"],vptrs[REF]["rtti"])
    def target(v,off):return next(e["binding"]["target_va"] for e in bodies[v]["edges"] if e["offset"]==off)
    assert target(const,88)==target(mut,84)==trait and target(trait,32)==allocator and target(allocator,44 if lane in (1,2,5) else 64)==element and target(element,36)==member
    assert target(allocator,28 if lane in (1,2,5) else 40)==PLACE
    assert target(move,88)==mut and target(cm,120)==const and target(cm,180)==move and target(mm,104)==move and target(mm,180)==const
    assert target(member,24 if lane in (1,2,5) else 28)==REF
    assert bodies[PLACE]["size"]==24 and bodies[REF]["size"]==48 and bodies[element]["size"]==64
    smarts={v for v,b in bodies.items() if b["name"].startswith("ubiservices::SmartPtr<") and ">::SmartPtr(" in b["name"]}
    assert len(smarts)==bool(ptrs)
    if ptrs:assert CAS in bodies and all(bodies[v]["size"]==56 for v in smarts)
    return dict(lane=lane,roots=new,all_roots=list(roots),vptrs=vptrs,smarts=sorted(smarts),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),dead=sorted(dead)),raws
def replay(d,raws,root,kind,seed):
    lane=d["lane"];row=ROWS[lane];stride,ptrs,scalars=row[9:];n=512//stride;sw=stride//8;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    # Distinct source ranges and a destination in separately allocated blocks.
    perm=(2,0,3,1) if seed&1 else (1,3,0,2)
    blocks=[[PAYLOAD+0x2000*(j*BLOCKS+k) for k in perm] for j in range(3)]
    def it(j,k):
        node,index=divmod(k,n);assert 0<=node<BLOCKS
        p=blocks[j][node];return [p+index*stride,p,p+n*stride,MAPS[j]+8*node]
    def loc(j,k):
        node,index=divmod(k,n);return blocks[j][node],index*stride
    start=(0,1,n-1,n//2,n-2,0,n-1,1)[mode%8]
    start2=(n-1,0,1,n//2)[mode%4]
    dest=(n-1,1,0,n//2)[mode%4]
    count=(0,1,2,3,n-1,n,n+1,n+2)[mode%8]
    count2=(0,1,2,3)[(mode//2)%4] if kind in (3,4) else 0
    if kind>=5:count=1;count2=0
    assert start+count<4*n and start2+count2<4*n and dest+count+count2<4*n
    vp=bias+d["vptrs"][row[8]]["point"]
    initial=[];counts=[2,3,7,11,17,31]
    for j in range(3):
        arr=[]
        for k in range(BLOCKS*n):
            elem=[(seed*0x100000001+j*0x123456789+k*0x9e3779b9+q*0x71234567)&MASK for q in range(sw)]
            if j<2:
                elem[1]=vp
                for off in ptrs:elem[off//8]=0 if mode in (0,7) or (k+j+off//8+mode)%4==0 else CTRL[(k+j+off//8+mode)%6]
            arr.extend(elem)
        initial.append(arr)
    iters=it(0,start)+it(0,start+count)+it(1,start2)+it(1,start2+count2)+it(2,dest)+[0xa9a9a9a9a9a9a9a9]*4
    regions={IT:pack(iters),ALLOC:bytes(16)}
    for j in range(3):
        regions[MAPS[j]]=pack(blocks[j])
        for k,p in enumerate(blocks[j]):regions[p]=pack(initial[j][k*n*sw:(k+1)*n*sw])
    for p,c in zip(CTRL,counts):
        q=bytearray((seed+j*11)&255 for j in range(32));struct.pack_into("<I",q,8,c);regions[p]=bytes(q)
    want={p:bytearray(b) for p,b in regions.items()}
    rd=set();wr=set()
    def copy_field(src,so,dst,do,size):
        rd.update(span(src+so,size));wr.update(span(dst+do,size))
        want[dst][do:do+size]=regions[src][so:so+size]
    def construct(j,k,dindex,tail=True):
        src,so=loc(j,k);dst,do=loc(2,dindex)
        wr.update(span(dst+do+8,12));struct.pack_into("<QI",want[dst],do+8,vp,0)
        for off in scalars:copy_field(src,so+off,dst,do+off,4)
        for off in ptrs:
            copy_field(src,so+off,dst,do+off,8);rd.update(span(dst+do+off,8))
            ptr,=struct.unpack_from("<Q",regions[src],so+off)
            if ptr:
                rd.update(span(ptr+8,4));wr.update(span(ptr+8,4))
                val,=struct.unpack_from("<I",want[ptr],8);assert val<0x7fffffff
                struct.pack_into("<I",want[ptr],8,val+1)
        if tail:copy_field(src,so+stride-8,dst,do+stride-8,8)
    for j,k,c,off in ((0,start,count,0),(1,start2,count2,count)):
        for t in range(c):construct(j,k+t,dest+off+t,kind!=8)
    def advance_map(j,k,c):
        for x in range(k//n+1,(k+c)//n+1):rd.update(span(MAPS[j]+8*x,8))
    def advance_it(at,k,c):
        if c:
            rd.update(span(at,8)|span(at+16,8));wr.update(span(at,8))
            if k//n!=(k+c)//n:rd.update(span(at+8,8)|span(at+24,8));wr.update(span(at,32))
    if kind<5:
        if kind in (0,1):
            # ABI passes iterator values indirectly; only first is mutated.
            rd|=span(IT,8)|span(IT+32,8)|span(IT+128,32)
            advance_it(IT,start,count);want[IT][:32]=pack(it(0,start+count))
        elif kind==2:rd|=span(IT,64)|span(IT+128,32)
        else:rd|=span(IT,160)
        wr|=span(OUT,32);want[IT][160:192]=pack(it(2,dest+count+count2))
        advance_map(0,start,count);advance_map(1,start2,count2);advance_map(2,dest,count+count2)
        # Only the last component of a combined operation uses the external
        # result iterator; earlier output lives on the original stack.
        advance_it(OUT,dest+count if kind in (3,4) else dest,count2 if kind in (3,4) else count)
        args=[IT,IT+32,IT+128,ALLOC] if kind<3 else [IT,IT+32,IT+64,IT+96,IT+128,ALLOC]
        args=args+[0]*(8-len(args))+[OUT]
    else:
        src,so=loc(0,start);dst,do=loc(2,dest)
        args=[ALLOC,dst+do,src+so] if kind in (5,6) else [dst+do+(8 if kind==8 else 0),src+so+(8 if kind==8 else 0)]
    bodies={b["va"]:b for b in d["bodies"]};allcalls=dict(d["calls"]);allbindings={r["branch_va"]:r for r in d["bindings"]}
    active=set();todo=[root];bindings={}
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            site=t+e["offset"]
            if site not in allcalls:continue
            b=allbindings[allcalls[site]];bindings[b["branch_va"]]=b;todo.append(b["target_va"])
    closure={v:raws[v] for v in active if v!=root};slots={}
    for p,r in bindings.items():
        closure[p]=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])
        assert slots.get(r["slot_va"],r["target_va"])==r["target_va"];slots[r["slot_va"]]=r["target_va"]
    for v,p in d["vptrs"].items():
        if v in active:
            assert p["got"] not in slots;slots[p["got"]]=p["table"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(root,raws[root],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not imm and not tls and reads==sorted(rd) and writes==sorted(wr)
    assert all(bytes(u.mem_read(p,len(b)))==want[p] for p,b in regions.items())
    assert not set(trace)&set(d["dead"])
    assert trace.count(row[8])==trace.count(REF)==count+count2
    assert trace.count(row[7])==(count+count2 if kind!=8 else 0)
    assert trace.count(PLACE)==(count+count2 if kind<=6 else 0)
    assert sum(trace.count(v) for v in d["smarts"])==(count+count2)*len(ptrs)
    stores=[p["store"] for p in d["vptrs"].values()]
    assert [pc for pc in trace if pc in stores]==[d["vptrs"][REF]["store"],d["vptrs"][row[8]]["store"]]*(count+count2)
    expected_slots={r["slot_va"]+j for p,r in bindings.items() if p in trace for j in range(8)}
    expected_slots|={p["got"]+j for v,p in d["vptrs"].items() if p["load"] in trace for j in range(8)}
    assert slot_reads==sorted(expected_slots)
    # Check every original transition and balanced ABI return.
    code={v+4*i:(v,w) for v,b in {root:raws[root],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==root
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if code.get(nxt,(None,))[0]!=owner:assert allcalls[pc]==nxt
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    if kind<5:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==OUT
    inp=[root,seed,kind,n,sw,start,start2,dest,count,count2,vp,len(ptrs),*ptrs,len(scalars),*scalars,*CTRL,*counts,*MAPS,*[v for arr in blocks for v in arr],*iters,*[v for arr in initial for v in arr]]
    result=unpack(bytes(u.mem_read(IT,192)))+[v for arr in blocks for p in arr for v in unpack(bytes(u.mem_read(p,n*stride)))]+[struct.unpack("<I",bytes(u.mem_read(p+8,4)))[0] for p in CTRL]
    return dict(va=root,seed=seed,inputs=inp,result=result,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads)
def generate(a):
    current,base,ledger,rank,old=read(a.inputs);a.out.mkdir()
    inspection=json.loads(pinned(a.inputs/"inspect"/"deque-construction-inspection.json",INSPECT_SHA))
    try:d,raws=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,base,ledger,rank,old,inspection,a.lane)
    except Exception:
        (a.out/"structural-failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"deque_construction_fixtures.txt").open("w") as f:
        f.write("gt403-deque-construction-v1\n")
        for v,k in sorted(d["roots"].items()):
            try:batch=[replay(d,raws,v,k,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(v);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=prior.jd.CATALOG,source_delta_artifact=PARENT,inspection_artifact=INSPECT,lane=a.lane,descriptor=d,models=models,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_construction_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==len(d["roots"]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=range(len(ROWS)),required=True);generate(p.parse_args())
