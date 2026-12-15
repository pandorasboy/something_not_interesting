#!/usr/bin/env python3
"""Actual SpaceId/ProfileId and AsyncResult<void*> pair construction. Distinct initialized source/destination, exact primary vptr stores and typed retains; no allocation, unwind, terminal release or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16873089470
PARENT_SHA="d80294defac75c4b219f8a02510ed99f8061631f61b691d7cd76a4433e65c8c2"
PARENT_SUMMARY="f9417eaff3fed52091bcec0bd2e281d728992d249ae2d4133a1105b8125d2968"
INSPECTION=16872528323
INS_SHA="551ef5bb18362b9e0d544905735018fe738c0fb3da157757aca56c253ce24c47"
COPY={0x1556c0c,0x165f828,0x1675a5c}
ARGS={0x1556bb4,0x159c6f0}
INTERNAL={0x1556c0c,0x165f828,0x1556bb4}
PROFILE={0x1675a5c,0x159c6f0}
ROOTS=COPY|ARGS
ABASE=0x1407a04
RESULT=0x145278c
IN=0x1452890
SPACE=0x1413038
PID=0x1412f3c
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
    assert len(rows)==len(ledger)==266 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8512
    assert summary["verified_union_count"]==30814 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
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
    expected={STRING:(0x14061b8,SMART),SMART:(SNAP,0x122962c),SNAP:(CAS,),CAS:(),0x14061b8:(),0x122962c:(),SPACE:(0x140a6e0,),PID:(0x140a6e0,),0x140a6e0:(STRING,),IN:(RESULT,),RESULT:(ABASE,0x151fcf0),ABASE:(0x151131c,),0x151131c:(0x155dd98,0x155de48),0x155dd98:(CAS,),0x155de48:(),0x151fcf0:(0x15673f0,0x15674a0),0x15673f0:(CAS,),0x15674a0:()}
    for v in ROOTS:expected[v]=(SPACE,IN) if v in INTERNAL else (PID,RESULT)
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"]
        di=list(dis.disasm(b,v));assert len(di)*4==len(b)
        assert [[x.mnemonic,x.op_str] for x in di]==r['asm']
        if v not in ROOTS:assert v in base|set(ledger)
        else:
            proof.new(r)
            aliases=r["aliases"];assert len(aliases)==2 and (aliases[0].replace("C1I","C2I",1) if v==0x1556c0c else aliases[0].replace("C1E","C2E",1))==aliases[1]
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
            if (v in ROOTS and off in ({68,76} if v in COPY else {64,72})) or (v==RESULT and off in {88,96}):
                dead.add(v+off);inactive.append(rec["symbol"])
            else:active.append(rec)
        if v in ROOTS:
            assert inactive==[("_ZN11ubiservices7SpaceIdD1Ev" if v in INTERNAL else "_ZN11ubiservices9ProfileIdD1Ev"),"_Unwind_Resume"]
            assert [e["offset"] for e in r["edges"]]==([28,52,68,76] if v in COPY else [32,48,64,72])
        if v==RESULT:assert inactive==["_ZN11ubiservices15AsyncResultBaseD2Ev","_Unwind_Resume"] and [e["offset"] for e in r["edges"]]==[28,72,88,96]
        assert tuple(e["target_va"] for e in active)==expected[v]
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in sorted(ROOTS):visit(v)
    types=rb.unique_defined(image,"_ZTI");points={}
    for v,ao,owner in ((ABASE,20,"ubiservices::AsyncResultBase"),(RESULT,36,"ubiservices::AsyncResult<void*>"),(IN,32,"ubiservices::AsyncResultInternal<void*>")):
        b=raw[v];w,l=struct.unpack_from("<II",b,ao)
        assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=rb.exact_pointer(image,got,proof.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=proof.vt[sym];at=tab["va"];rt="_ZTI"+sym[4:]
        assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner
        tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tab["size"]>=24 and at%8==0 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and tr and tr["binding"]!="external_symbol_identity" and rt in proof.types
        assert struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        aliases=rows[v]["aliases"];assert len(aliases)==2 and aliases[0].replace("C1E","C2E",1)==aliases[1]
        points[v]=dict(got=got,table=at,point=at+16,rtti=rt,owner=owner,relocation=gp,rtti_relocation=tr,store=ao+12)
    paths=[proof.path(points[a]["rtti"],points[b]["rtti"]) for a,b in ((RESULT,ABASE),(IN,RESULT))]
    assert all(paths)
    return raw,edges,dead,rows,points,paths
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    arg=v in ARGS
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    src=bytearray((i*11+seed*7)&255 for i in range(SIZE))
    src2=bytearray((i*19+seed*3)&255 for i in range(SIZE))
    ctrls=[bytearray((i*7+seed*11+j)&255 for i in range(32)) for j in range(3)]
    counts=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffffc,99)
    for j,c in enumerate(ctrls):sd.put(c,8,max(1,counts[mode]-j),4)
    ptrs=[CTRL[j] if mode&(1<<j) else 0 for j in range(3)]
    second=SRC2 if arg else SRC
    start=0 if arg else 16
    fields=[(8,SRC,8),(24,second,start+8),(32,second,start+16)]
    chain=[ABASE,RESULT]+([IN] if v in INTERNAL else [])
    inputs={SRC:src,SRC2:src2}
    for j,(_,p,o) in enumerate(fields):sd.put(inputs[p],o,ptrs[j],8)
    point=bias+points[chain[-1]]["point"];sd.put(inputs[second],start,point,8)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls];sd.put(want,16,point,8)
    rd=set();wr=sd.span(base+16,8)
    for j,(d,p,o) in enumerate(fields):
        ptr=ptrs[j];sd.put(want,d,ptr,8);rd|=sd.span(p+o,8)|sd.span(base+d,8);wr|=sd.span(base+d,8)
        if ptr:
            k=CTRL.index(ptr);rd|=sd.span(ptr+8,4);wr|=sd.span(ptr+8,4);sd.put(wc[k],8,sd.get(wc[k],8,4)+1,4)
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
    for at in chain:
        q=points[at];assert slots.get(q["got"],q["table"])==q["table"];slots[q["got"]]=q["table"]
    regions={base:bytes(obj),SRC:bytes(src),SRC2:bytes(src2),**{p:bytes(c) for p,c in zip(CTRL,ctrls)}}
    args=[base,SRC]+([SRC2] if arg else [])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src and bytes(u.mem_read(SRC2,SIZE))==src2
    for p,c in zip(CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(CAS)==sum(bool(p) for p in ptrs[:len(fields)]) and not set(trace)&dead
    assert trace.count(STRING)==trace.count(0x140a6e0)==trace.count(0x151131c)==trace.count(0x151fcf0)==1
    assert trace.count(SPACE)==int(v in INTERNAL) and trace.count(PID)==int(v in PROFILE)
    stores=[at+points[at]["store"] for at in chain]
    assert [pc for pc in trace if pc in stores]==stores and all(trace.count(at)==1 for at in chain)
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
    vals=[v,seed,point,*obj,*src,*src2,*[x for c in ctrls for x in c]]
    out=[*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*u.mem_read(SRC2,SIZE),*[x for p in CTRL for x in u.mem_read(p,32)]]
    return vals+out,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=vals,result=out)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows,points,paths=derive(i)
        cases=[];models=[]
        with (out/"id_result_pair_copy_fixtures.txt").open("w") as f:
            f.write("gt403-id-result-pair-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],points=points,paths=paths,dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"id_result_pair_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
