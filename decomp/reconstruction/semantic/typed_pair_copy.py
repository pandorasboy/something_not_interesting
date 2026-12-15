#!/usr/bin/env python3
"""Typed WebSocket pairs, StatCommunityFields pairs and RequirementInfo: original member constructors and exact padding. Initialized distinct objects, nullable positive counts, no allocation/unwind/concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16872842346
PARENT_SHA="a6dd6060dc8916110bc60d40936ec10341b1e522c110db627a3299a3a35a8164"
PARENT_SUMMARY="2049e0af986755d6e0c4484631ed2d14c2164232c68296d9ee10dd032bfc105d"
INSPECTION=16872528323
INS_SHA="551ef5bb18362b9e0d544905735018fe738c0fb3da157757aca56c253ce24c47"
COPY={0x166810c,0x167cda4,0x1572808}
ARGS={0x156cc34,0x15b2e5c}
WS={0x166810c,0x156cc34}
STAT={0x167cda4,0x15b2e5c}
REQ=0x1572808
COMM=0x15b2de4
OPTION=0x1552c94
ROOTS=COPY|ARGS
STRING=0x1443348
SMART=0x151cfd0
SNAP=0x15693fc
CAS=0x140614c
SRC=0x900100
SRC2=0xc00100
CTRL=(0xa00100,0xb00100,0xd00100)
SIZE=64
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==261 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8352
    assert summary["verified_union_count"]==30809 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"pair-member-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and len(ins["bodies"])==382
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==382
    assert ROOTS<=set(ins['roots'])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set()
    expected={STRING:(0x14061b8,SMART),SMART:(SNAP,0x122962c),SNAP:(CAS,),CAS:(),0x14061b8:(),0x122962c:(),COMM:(STRING,OPTION,OPTION,OPTION),OPTION:(),0x1413038:(0x140a6e0,),0x140a6e0:(STRING,),0x151f6b4:(0x156c7f4,0x156c22c),0x151e5e8:(0x156b784,0x156b834),0x156c7f4:(CAS,),0x156b784:(CAS,),0x156c22c:(),0x156b834:()}
    for v in ROOTS:expected[v]=(0x151f6b4,0x151e5e8) if v in WS else (STRING,COMM if v in STAT else 0x1413038)
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"]
        di=list(dis.disasm(b,v));assert len(di)*4==len(b)
        assert [[x.mnemonic,x.op_str] for x in di]==r['asm']
        if v not in ROOTS:assert v in base|set(ledger)
        else:
            proof.new(r)
            aliases=r["aliases"];assert len(aliases)==2 and aliases[0].replace("C1E","C2E",1)==aliases[1]
            assert len(b)==(92 if v in COPY else 88)
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b)}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive=[]
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"]
            assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert di[off//4].mnemonic=="bl" and di[off//4].operands[0].imm==rec["branch_va"]
            w,=struct.unpack_from("<I",b,off)
            assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            if "kind" in e:assert e["kind"]=="call"
            assert bytes.fromhex("".join(bytes.fromhex(w)[::-1].hex() for w in rec["words"]))==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            if v in ROOTS and off in ({68,76} if v in COPY else {64,72}):
                dead.add(v+off);inactive.append(rec["symbol"])
            else:active.append(rec)
        if v in ROOTS:
            assert inactive==[("_ZN11ubiservices8SmartPtrINS_19WebSocketConnectionEED1Ev" if v in WS else "_ZN11ubiservices6StringD1Ev"),"_Unwind_Resume"]
            assert [e["offset"] for e in r["edges"]]==([28,52,68,76] if v in COPY else [32,48,64,72])
        assert tuple(e["target_va"] for e in active)==expected[v]
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in sorted(ROOTS):visit(v)
    return raw,edges,dead,rows
def fixture(v,seed,raw,edges,dead):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    arg=v in ARGS
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    src=bytearray((i*11+seed*7)&255 for i in range(SIZE))
    src2=bytearray((i*19+seed*3)&255 for i in range(SIZE))
    ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(3)]
    counts=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffffc,99)
    for j,c in enumerate(ctrls):sd.put(c,8,max(1,counts[mode]-j),4)
    ptrs=[CTRL[j] if mode&(1<<j) else 0 for j in range(2)]
    if mode>=8 and v not in WS:ptrs[1]=ptrs[0] if mode&2 else 0
    second=SRC2 if arg else SRC
    start=0 if arg else 8
    member=0 if v in WS else 8
    fields=[(0,SRC,0),(8+member,second,start+member)]
    inputs={SRC:src,SRC2:src2}
    for j,(_,p,o) in enumerate(fields):sd.put(inputs[p],o,ptrs[j],8)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls]
    rd=set();wr=set()
    for j,(d,p,o) in enumerate(fields):
        ptr=ptrs[j];sd.put(want,d,ptr,8);rd|=sd.span(p+o,8)|sd.span(base+d,8);wr|=sd.span(base+d,8)
        if ptr:
            k=CTRL.index(ptr);rd|=sd.span(ptr+8,4);wr|=sd.span(ptr+8,4);sd.put(wc[k],8,sd.get(wc[k],8,4)+1,4)
    if v in STAT:
        for off in (16,28,40):
            d=8+off;s=start+off;n=11
            want[d:d+n]=inputs[second][s:s+n];rd|=sd.span(second+s,n);wr|=sd.span(base+d,n)
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS and not any(ptrs[:len(fields)]):continue
            plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            assert slots.get(rec["slot_va"],t)==t
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    regions={base:bytes(obj),SRC:bytes(src),SRC2:bytes(src2),**{p:bytes(c) for p,c in zip(CTRL,ctrls)}}
    args=[base,SRC]+([SRC2] if arg else [])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src and bytes(u.mem_read(SRC2,SIZE))==src2
    for p,c in zip(CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(CAS)==sum(bool(p) for p in ptrs[:len(fields)]) and not set(trace)&dead
    if v in WS:
        assert all(trace.count(x)==1 for x in (0x151f6b4,0x151e5e8,0x156c7f4,0x156c22c,0x156b784,0x156b834))
        assert not trace.count(STRING)
    else:
        assert trace.count(STRING)==trace.count(SMART)==trace.count(SNAP)==2
        assert trace.count(COMM)==int(v in STAT) and trace.count(OPTION)==3*int(v in STAT)
        assert trace.count(0x1413038)==trace.count(0x140a6e0)==int(v==REQ)
    code={at+4*i:(at,w) for at,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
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
    vals=[v,seed,*obj,*src,*src2,*[x for c in ctrls for x in c]]
    out=[*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*u.mem_read(SRC2,SIZE),*[x for p in CTRL for x in u.mem_read(p,32)]]
    return vals+out,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=vals,result=out)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows=derive(i)
        cases=[];models=[]
        with (out/"typed_pair_copy_fixtures.txt").open("w") as f:
            f.write("gt403-typed-pair-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"typed_pair_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
