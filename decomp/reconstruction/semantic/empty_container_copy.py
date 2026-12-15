#!/usr/bin/env python3
"""Actual String plus empty vector and empty typed red-black-tree copies.
Distinct initialized objects, null storage, positive uncontended counts and
self-linked empty tree headers. No allocation, unwind, nonempty copy or concurrency."""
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
REFERENCE=16871445324
REF_SHA="1dae48a2c72c0b566972fc92915a8a4ea8460c003e031dd5f2547b604e16c569"
TREE_GROUP="19cf0059630119369b38c9f7b52d7c547d49f57e484e2ac9d4330365b73d1efb"
TREES={0x1560c58,0x1562774,0x1571b50,0x1577270,0x1590ce8,0x1591344,0x15968c4,0x15a1934,0x15a23d8,0x1604c84,0x1628224,0x1633118,0x163615c}
VECTORS={0x14ebff4,0x159fba8,0x14d82e4}
ARG=0x14d82e4
ROOTS=TREES|VECTORS
STRING=0x1443348
CAS=0x140614c
VECTOR=0x140ac88
ALLOC=0x15c0014
EMPTY=0x155e594
SRC=0x900100
SRC2=0xc00100
CTRL=0xa00100
SIZE=128
TREE_REF=0x1571220
TREE_ACTIVE=(32,36,52,60)
TREE_DEAD={88,100,112,128,140,152,160,172,184,192}
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==266 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==8512
    assert summary["verified_union_count"]==30814 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def masked(b,offs):
    w=list(x[0] for x in struct.iter_unpack("<I",b))
    for o in offs:
        assert w[o//4]&0xfc000000==0x94000000
        w[o//4]&=0xfc000000
    return struct.pack("<"+"I"*len(w),*w)
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"pair-member-inspection.json",INS_SHA))
    ref=json.loads(pinned(i/"reference"/"forwarding-constructor-inspection.json",REF_SHA))
    assert ins["elf_sha256"]==ref["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==ref["coverage_credit"]==0 and len(ins["bodies"])==382 and len(ref["bodies"])==764
    rows={r["va"]:r for r in ins["bodies"]};refs={r["va"]:r for r in ref["bodies"]}
    assert VECTORS<=set(ins["roots"])
    group=proof.groups[TREE_GROUP];members={r["va"]:r for r in group["members"]}
    assert len(members)==14 and set(members)-base-set(ledger)==TREES and TREE_REF in members
    rows.update({v:members[v] for v in TREES});rows.update({v:r for v,r in proof.deps.items() if v not in rows})
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set();tree_desc={}
    skip={**{v:({64,72} if v==ARG else {68,76}) for v in VECTORS},0x1511ca0:{152,160},ALLOC:{36},EMPTY:{44,56,72,80,132,140,144,160,164},**{v:TREE_DEAD for v in TREES}}
    spec={**{v:(STRING,VECTOR) for v in VECTORS},STRING:(0x14061b8,0x151cfd0),0x14061b8:(),0x151cfd0:(0x15693fc,0x122962c),0x15693fc:(CAS,),CAS:(),0x122962c:(),VECTOR:(0x1511ca0,),0x1511ca0:(0x15176e0,0x155e54c,0x155e538,0x155e560,0x1511d54,0x1511d88,0x155d56c,EMPTY),0x15176e0:(),0x155e54c:(),0x155e538:(),0x155e560:(0x15b59d0,0x15b5a0c),0x15b59d0:(0x15b7470,),0x15b7470:(),0x15b5a0c:(ALLOC,),ALLOC:(),0x1511d54:(0x155e648,),0x1511d88:(0x155e648,),0x155e648:(),0x155d56c:(),EMPTY:(0x1511dbc,),0x1511dbc:(0x155e66c,0x155e66c),0x155e66c:()}
    template=proof.exact(refs[TREE_REF]);impl_template=proof.exact(refs[0x15c5768])
    def exact_leaf(v,reference):
        assert v in base|set(ledger) and v in symbols
        r=refs[reference];size,={n for n,_ in symbols[v]}
        assert size==r["size"]==int(current[v]["symbol_extent_bytes"]) and v+size<=mc.NEXT_START.get(v,v+size) and text[3]<=v<v+size<=text[3]+text[5]
        b=image.file_bytes(v,size);assert rb.digest(b)==r["body_sha256"] and not image.overlaps_reloc(v,size)
        assert current[v]["name"] and current[v]["defined_symbol"]=="1"
        rec=dict(va=v,size=size,name=current[v]["name"],body_sha256=rb.digest(b),aliases=sorted(a for _,a in symbols[v]),edges=[],asm=r["asm"])
        if v in rows:
            assert proof.exact(rows[v])==b and not rows[v]["edges"]
        else:rows[v]=rec
        spec[v]=()
    for v in sorted(TREES):
        r=members[v];proof.new(r);b=proof.exact(r)
        assert len(b)==228 and sorted(e["offset"] for e in r["edges"])==sorted(set(TREE_ACTIVE)|TREE_DEAD)
        assert masked(b,sorted(set(TREE_ACTIVE)|TREE_DEAD))==masked(template,sorted(set(TREE_ACTIVE)|TREE_DEAD))
        active=[proof.binding(r,b,o) for o in TREE_ACTIVE]
        get,select,impl,begin=[e["target_va"] for e in active]
        assert "_M_get_Node_allocator" in active[0]["symbol"] and "_S_select_on_copy" in active[1]["symbol"] and "_Rb_tree_impl" in active[2]["symbol"] and "_M_root" in active[3]["symbol"]
        exact_leaf(get,0x15c5754);exact_leaf(select,0x15c5740);exact_leaf(begin,0x15c57c0)
        q=rows[impl];ib=proof.exact(q)
        assert impl in base|set(ledger) and len(ib)==88 and [e["offset"] for e in q["edges"]]==[28,76] and masked(ib,[28,76])==masked(impl_template,[28,76])
        alloc,init=[proof.binding(q,ib,o) for o in (28,76)]
        assert "ContainerAllocator" in alloc["symbol"] and ("C2ERK" in alloc["symbol"] or "C1ERK" in alloc["symbol"]) and "_M_initialize" in init["symbol"]
        exact_leaf(alloc["target_va"],0x16145ec);exact_leaf(init["target_va"],0x1614600)
        spec[v]=(get,select,impl,begin);spec[impl]=(alloc["target_va"],init["target_va"])
        tree_desc[v]=dict(impl=impl,allocator=alloc["target_va"],initialize=init["target_va"],begin=begin)
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,len(b))
        di=list(dis.disasm(b,v));assert len(di)*4==len(b)
        if "asm" in r:
            refasm=r["asm"]
            if refasm and isinstance(refasm[0],dict):
                assert [dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]==refasm,(hex(v),r["name"])
            else:
                assert [[x.mnemonic,x.op_str] for x in di]==refasm,(hex(v),r["name"])
        if v in ROOTS:
            proof.new(r);aliases=r["aliases"];assert len(aliases)==2 and aliases[0].replace("C1E","C2E",1)==aliases[1]
        else:assert v in base|set(ledger)
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b)}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive=[];all_edges={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"]
            assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert di[off//4].mnemonic=="bl" and di[off//4].operands[0].imm==rec["branch_va"]
            w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            if "kind" in e:assert e["kind"]=="call"
            assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            all_edges[off]=rec
            if off in skip.get(v,set()):dead.add(v+off);inactive.append(rec["symbol"])
            else:active.append(rec)
        assert skip.get(v,set())<=set(all_edges)
        if v in VECTORS:
            assert len(b)==(88 if v==ARG else 92) and inactive==["_ZN11ubiservices6StringD1Ev","_Unwind_Resume"]
        assert tuple(e["target_va"] for e in active)==spec[v],(hex(v),active)
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in sorted(ROOTS):visit(v)
    return raw,edges,dead,rows,tree_desc
def fixture(v,seed,raw,edges,dead,tree_desc):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));src2=bytearray((j*19+seed*3)&255 for j in range(SIZE));ctrl=bytearray((j*7+seed*11)&255 for j in range(32))
    count=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffffc,99)[mode]
    sd.put(ctrl,8,count,4);ptr=CTRL if mode&1 and v in VECTORS else 0
    want=bytearray(obj);wc=bytearray(ctrl);rd=set();wr=set();args=[base,SRC]
    if v in TREES:
        sd.put(src,8,0,4);sd.put(src,16,0,8);sd.put(src,24,SRC+8,8);sd.put(src,32,SRC+8,8);sd.put(src,40,0,8)
        sd.put(want,8,0,4);sd.put(want,16,0,8);sd.put(want,24,base+8,8);sd.put(want,32,base+8,8);sd.put(want,40,0,8)
        rd|=sd.span(SRC+16,8);wr|=sd.span(base+8,4)|sd.span(base+16,32)
    else:
        sd.put(src,0,ptr,8);sd.put(want,0,ptr,8)
        vector_src,off=(src2,0) if v==ARG else (src,8)
        vector_src[off:off+24]=bytes(24);want[8:32]=bytes(24)
        if v==ARG:args.append(SRC2)
        rd|=sd.span(SRC,8)|sd.span(base,8)|sd.span((SRC2 if v==ARG else SRC)+off,16)|sd.span(base+8,8)
        wr|=sd.span(base,32)
        if ptr:rd|=sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4);sd.put(wc,8,count+1,4)
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS and not ptr:continue
            plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            assert slots.get(rec["slot_va"],t)==t
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    regions={base:bytes(obj),SRC:bytes(src),SRC2:bytes(src2),CTRL:bytes(ctrl)}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src and bytes(u.mem_read(SRC2,SIZE))==src2 and bytes(u.mem_read(CTRL,32))==wc
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and not set(trace)&dead
    assert trace.count(CAS)==int(bool(ptr))
    if v in TREES:
        q=tree_desc[v];assert all(trace.count(q[k])==1 for k in ("impl","allocator","initialize","begin"))
    else:
        assert all(trace.count(x)==1 for x in (STRING,VECTOR,0x1511ca0,ALLOC,EMPTY,0x1511dbc))
        assert trace.count(0x155e66c)==2
    code={at+4*j:(at,w) for at,b in {v:raw[v],**closure}.items() for j,(w,) in enumerate(struct.iter_unpack("<I",b))}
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
    vals=[v,seed,base,SRC,SRC2,CTRL,*obj,*src,*src2,*ctrl]
    result=[*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*u.mem_read(SRC2,SIZE),*u.mem_read(CTRL,32)]
    return vals+result,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,args=args,inputs=vals,result=result)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows,tree_desc=derive(i)
        cases=[];models=[]
        with (out/"empty_container_copy_fixtures.txt").open("w") as f:
            f.write("gt403-empty-container-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,tree_desc);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,reference_artifact=REFERENCE,models=models,rejected=[],tree_desc=tree_desc,dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"empty_container_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
