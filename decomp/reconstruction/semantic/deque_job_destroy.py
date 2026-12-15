#!/usr/bin/env python3
"""Job SmartPtr and Job-pair deque destruction, exact original iterator,
range, allocator, pair and atomic release closure. Positive surviving
reference counts only; no terminal disposal, allocation, unwind or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
from string_map_equality import sd,mc,pinned,Cs,CS_ARCH_ARM64,CS_MODE_ARM,sha,words
import bulk_shared_families as bs
ROOTS=((0x1568258,0x15be934),(0x156830c,0x15beae4))
ITER=(0x1568204,0x151c554)
RANGE=(0x1610170,0x1610290)
BUF=(0x1610154,0x1610274)
ALLOC=(0x15681f0,0x15682f8)
TRAIT=(0x1641db4,0x1641e4c)
DESTROY=(0x15683d0,0x1610c5c)
ADDRESS=(0x1641dd8,0x1641e70)
SMART=0x15115b4
PAIR=0x1441280
EXCHANGE=0x155e0c8
DECREF=bs.DECREF
DEC=bs.DEC
BUFSIZE=0x1406ee8
CASES=32
CATALOG=16802044176
DELTA=16844873454
INV_SHA="0943ebe6a0a56837e9d1c42432523e480d5edf6d83ae31f999524e795414a19d"
LEDGER_SHA="0da4477bd01cad7fb2e20b2a079e4385b7a7a9331f3148e18f54f1d29d726b22"
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
OLD_SHA=bs.INSPECT_SHA
GROUP="e22e22dbe73ecb10872174e78e405685f7518d90de7437c89109b816e2730c71"
EXCLUDED={0x1777564,0x177758c}
def read(i):
    rows=list(csv.DictReader(pinned(i/"catalog"/"native-functions.tsv",INV_SHA).decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in rows}
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    rows=list(csv.DictReader(pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"delta"/"verified-delta-summary.json","e2212d48e2eab034b2b72e84781d922c83e76ed14a4b34ed53514e8a86a7bedd"))
    assert len(defined)==48120 and len(base)==30247 and len(rows)==len(ledger)==62
    assert set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==1984
    assert summary["verified_union_count"]==30309 and summary["delta_sha256"]==LEDGER_SHA
    assert summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert not (base|set(ledger))&EXCLUDED
    assert set(sum(ROOTS,()))<=defined-base-set(ledger)-EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    old=json.loads(pinned(i/"old"/"scale-family-evidence.json",OLD_SHA))
    assert rank["elf_sha256"]==old["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==old["coverage_credit"]==0
    return current,base,ledger,rank,old
def derive(data,current,base,rank,old,lane):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for m in rank["bounded_direct_dependencies"]}
    saved.update({m["va"]:m for g in rank["groups"] for m in g["members"]})
    historic={m["va"]:m for m in old["bounded_direct_dependencies"]}
    historic.update({m["va"]:m for g in old["groups"] for m in g["members"]})
    wrapper,aux=ROOTS[lane]; stride=8*(lane+1)
    expected={wrapper:{ITER[lane],aux},aux:{BUF[lane],ALLOC[lane],RANGE[lane]},
        ITER[lane]:set(),BUF[lane]:{BUFSIZE},BUFSIZE:set(),ALLOC[lane]:set(),
        RANGE[lane]:{ADDRESS[lane],TRAIT[lane]},ADDRESS[lane]:set(),
        TRAIT[lane]:{DESTROY[lane]},DESTROY[lane]:{PAIR if lane else SMART},
        SMART:{EXCHANGE,DECREF},EXCHANGE:set(),DECREF:{DEC},DEC:set()}
    if lane:expected[PAIR]={SMART}
    assert set(expected)-{wrapper,aux}<=base
    assert current[SMART]["semantic_model"]=="BulkSharedFamiliesModel::SmartPtrDispose"
    assert current[RANGE[lane]]["semantic_model"]=="PointerRangeDestroyModel::Destroy"
    assert current[DECREF]["semantic_model"]=="RefcountedSmartptrDestructorsModel::DecRef"
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert g["count"]==14 and wrapper in {m["va"] for m in g["members"]}
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    bodies={};raws={};stubs={}
    for v,targets in sorted(expected.items()):
        n,={n for n,_ in symbols[v]};row=current[v]
        assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n)
        body=dict(va=v,name=row["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=sha(raw),words=words(raw))
        if v in (SMART,EXCHANGE,DECREF):assert v in historic
        for source in (saved,historic):
            if v in source:assert all(source[v][k]==body[k] for k in ("name","size","aliases","body_sha256"))
        instr=list(cs.disasm(raw,v));assert len(instr)*4==n
        edges=[];actual=set()
        for x in instr:
            if x.mnemonic in ("br","blr"):
                assert v==DECREF and x.address==DECREF+60 and x.mnemonic=="blr"
            assert x.mnemonic not in ("adr","adrp")
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:
                assert x.mnemonic=="b";continue
            rec=mc.STUBS[t]
            assert rec["kind"]=="defined_plt" and words(image.file_bytes(t,16))==rec["words"]
            target=rec["target_va"];assert target in targets and rec["symbol"] in {a for _,a in symbols[target]}
            actual.add(target);stubs[t]=rec
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        assert actual==targets,(hex(v),actual,targets)
        for source in (saved,historic):
            if v in source:assert edges==source[v]["edges"],(hex(v),"rank edges")
        body["edges"]=edges;bodies[v]=body;raws[v]=raw
    assert bodies[wrapper]["size"]==72 and bodies[aux]["size"]==288 and bodies[RANGE[lane]]["size"]==80
    norm=list(struct.unpack("<18I",raws[wrapper]))
    for e in bodies[wrapper]["edges"]:norm[e["offset"]//4]&=0xfc000000
    assert sha(struct.pack("<18I",*norm))==GROUP
    assert bodies[EXCHANGE]["body_sha256"]==bs.EXCHANGE_SHA and bodies[DECREF]["body_sha256"]==bs.DECREF_SHA
    ins=list(cs.disasm(raws[BUF[lane]],BUF[lane]))[2]
    assert ins.mnemonic=="mov" and ins.reg_name(ins.operands[0].reg) in ("x0","w0") and ins.operands[1].imm==stride
    return bodies,raws,stubs
def fixture(bodies,raws,stubs,lane,v,seed):
    stride=8*(lane+1);n=512//stride;mode=seed//2
    # Valid ranges: empty, same block, adjacent blocks and one full interior block.
    ranges=((0,0),(2,3),(3,7),(n-1,n-1),(n-2,n),(n-1,n+1),
            (n-3,n+3),(n-4,2*n+2),(n-1,2*n),(0,n-1),
            (n+1,n+5),(2*n+3,2*n+4),(n+2,n+2),(n-3,2*n+3),(n-1,n),(2*n,2*n+5))
    lo,hi=ranges[mode];assert 0<=lo<=hi<3*n
    obj=0x710100; a=0x720100; b=0x730100; mp=0x740100
    blocks=[0x800100+j*0x1000 for j in range(3)]
    ctrl=[0x900100+j*0x1000 for j in range(3)]
    def span(p,s):return set(range(p,p+s))
    def qwords(*x):return struct.pack("<"+"Q"*len(x),*x)
    def it(i):
        j,k=divmod(i,n);return qwords(blocks[j]+k*stride,blocks[j],blocks[j]+512,mp+8*j)
    regions={obj:bytes((seed+j*13)&255 for j in range(80)),a:it(lo),b:it(hi),mp:qwords(*blocks)}
    initial=[];count=[2,3,7]
    for j in range(3*n):
        key=(seed*0x100000001+j*0x9e3779b9)&((1<<64)-1) if lane else 0
        ptr=0 if mode in (0,3,12) or (j+mode)%4==0 else ctrl[(j+mode)%3]
        initial.append((key,ptr))
        if lo<=j<hi and ptr:count[ctrl.index(ptr)]+=1
    for j,p in enumerate(blocks):
        regions[p]=b"".join(qwords(*x) if lane else qwords(x[1]) for x in initial[j*n:(j+1)*n])
    for p,c in zip(ctrl,count):
        q=bytearray((seed+j*11)&255 for j in range(32));struct.pack_into("<I",q,8,c);regions[p]=bytes(q)
    want={p:bytearray(q) for p,q in regions.items()}
    rd=span(a,32)|span(b,32) if v==ROOTS[lane][0] else span(a,8)|span(a+24,8)|span(b,8)|span(b+24,8)
    wr=set()
    if lo//n!=hi//n:
        rd|=span(a+16,8)|span(b+8,8)
        for j in range(lo//n+1,hi//n):rd|=span(mp+8*j,8)
    live=0
    for i in range(lo,hi):
        j,k=divmod(i,n);p=blocks[j];off=k*stride+8*lane
        rd|=span(p+off,8);wr|=span(p+off,8);struct.pack_into("<Q",want[p],off,0)
        ptr=initial[i][1]
        if ptr:
            live+=1;rd|=span(ptr+8,4);wr|=span(ptr+8,4)
            c,=struct.unpack_from("<I",want[ptr],8);assert c>=2
            struct.pack_into("<I",want[ptr],8,c-1)
    active=set();todo=[v]
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t);todo.extend(e["binding"]["target_va"] for e in bodies[t]["edges"])
    bindings={e["target"]:e["binding"] for t in active for e in bodies[t]["edges"]}
    assert all(stubs[p]==r for p,r in bindings.items())
    closure={t:raws[t] for t in active if t!=v}
    slots={}
    for p,r in bindings.items():
        closure[p]=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])
        assert slots.get(r["slot_va"],r["target_va"])==r["target_va"]
        slots[r["slot_va"]]=r["target_va"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raws[v],seed,[obj,a,b,obj],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert all(bytes(u.mem_read(p,len(q)))==want[p] for p,q in regions.items())
    assert trace.count(ROOTS[lane][1])==1 and trace.count(ITER[lane])==(2 if v==ROOTS[lane][0] else 0)
    assert trace.count(RANGE[lane])==(1 if lo//n==hi//n else hi//n-lo//n+1)
    assert trace.count(SMART)==trace.count(EXCHANGE)==trace.count(DESTROY[lane])==hi-lo
    assert trace.count(DECREF)==trace.count(DEC)==live and DECREF+60 not in trace
    if lane:assert trace.count(PAIR)==hi-lo
    assert slot_reads==sorted({r["slot_va"]+j for p,r in bindings.items() if p in trace for j in range(8)})
    # Check every original transition, all PLT target identities and balanced returns.
    bias=0x40000000+((seed&1)<<32);code={p+4*i:(p,w) for p,q in {v:raws[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",q))}
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if code.get(nxt,(None,))[0]!=owner:assert nxt in bindings
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    result=[]
    for p in blocks:
        raw=bytes(u.mem_read(p,512))
        for k in range(n):
            result.extend((struct.unpack_from("<Q",raw,k*stride)[0] if lane else 0,struct.unpack_from("<Q",raw,k*stride+8*lane)[0]))
    result+= [struct.unpack("<I",bytes(u.mem_read(p+8,4)))[0] for p in ctrl]
    vals=[v,seed,lane,n,lo,hi,*ctrl,*count,*[x for item in initial for x in item]]
    return dict(va=v,seed=seed,inputs=vals,result=result,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads)
def generate(a):
    current,base,ledger,rank,old=read(a.inputs)
    a.out.mkdir();models=[];cases=[];rejected=[]
    try:
        bodies,raws,stubs=derive((a.inputs/"libgrowtopia.so").read_bytes(),current,base,rank,old,a.lane)
    except Exception:
        (a.out/"deque_job_destroy_structural_failure.txt").write_text(traceback.format_exc());raise
    with (a.out/"deque_job_destroy_fixtures.txt").open("w") as f:
        f.write("gt403-deque-job-destroy-v1\n")
        for v in ROOTS[a.lane]:
            try:batch=[fixture(bodies,raws,stubs,a.lane,v,s) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(bodies[v]);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,lane=a.lane,models=models,cases=cases,closure=list(bodies.values()),bindings=list(stubs.values()),rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_job_destroy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==2 and len(cases)==64 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--lane",type=int,choices=(0,1),required=True)
    generate(p.parse_args())
