#!/usr/bin/env python3
"""Actual UserInfo and UserId/UserInfo pair copy. Initialized distinct source and destination, null-storage ProfileInfo vectors, nullable positive shared String controls; no nonempty copy, allocation, unwind, disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16885839094
PARENT_SHA="478ad174d4230e46920d5d888f1d4ce2dec896b39efd823f52e589cbc15cd460"
PARENT_SUMMARY="e508a689c6e5900f7dcd635edd16fcdcabc2c542cadb4e2865efed0b34f2d407"
INSPECTION=16886476543
INS_SHA="647fc31551163f247898ee71b52a9afdc4445325fbacf5fe39bc11e1cf3bd589"
USER=0x15967bc
PAIR=0x1673c44
ROOTS={USER,PAIR}
STRING=0x1443348
CAS=0x140614c
SRC=0x900100
SRC2=0xc00100
CTRL=0xa00100
SIZE=128
CLOSURE_ONLY=set()
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==68 and baseline.ROOTS<=set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==2176
    assert summary["verified_union_count"]==30923 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    assert CLOSURE_ONLY<=defined-base-set(ledger)-ROOTS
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
    ins=json.loads(pinned(i/"inspection"/"post188-constructor-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and len(ins["bodies"])==1090 and ins["source_catalog_artifact"]==baseline.CATALOG and ins["source_inventory_sha256"]==baseline.INV_SHA
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==1090 and PAIR in ins["roots"] and USER in rows
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set()
    skip={PAIR:{68,76},USER:{84,92},0x15e6fc8:{152,160},0x15f38bc:{36},0x15f38f8:{44,56,72,80,132,140,144,160,164}}
    spec={PAIR:(0x14bab90,USER),USER:(0x14bab90,0x1596798),0x14bab90:(0x140a6e0,),0x140a6e0:(STRING,),STRING:(0x14061b8,0x151cfd0),0x151cfd0:(0x15693fc,0x122962c),0x15693fc:(CAS,),0x1596798:(0x15e6fc8,),0x15e6fc8:(0x15a3300,0x1628cd0,0x1628cbc,0x1628ce4,0x1542560,0x1542594,0x15a329c,0x15f38f8),0x1628ce4:(0x1631518,0x1654ebc),0x1631518:(0x165bd34,),0x1654ebc:(0x15f38bc,),0x1542560:(0x1593ea8,),0x1542594:(0x1593ea8,),0x15f38f8:(0x15425c8,),0x15425c8:(0x1593ecc,0x1593ecc)}
    for t in {t for targets in spec.values() for t in targets}:spec.setdefault(t,())
    assert len(spec)==27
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
        else:assert v in base|set(ledger)|CLOSURE_ONLY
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
        if v in ROOTS:
            assert len(b)==(92 if v==PAIR else 108) and inactive==["_ZN11ubiservices6UserIdD1Ev","_Unwind_Resume"]
            assert [e["offset"] for e in r["edges"]]==([28,52,68,76] if v==PAIR else [40,64,84,92])
        assert tuple(e["target_va"] for e in active)==spec[v],(hex(v),active)
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in sorted(ROOTS):visit(v)
    assert set(raw)==set(spec)
    return raw,edges,dead,rows
def fixture(v,seed,raw,edges,dead):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));src2=bytearray((j*19+seed*3)&255 for j in range(SIZE));ctrl=bytearray((j*7+seed*11)&255 for j in range(32))
    count=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffffc,99)[mode]
    sd.put(ctrl,8,count,4)
    want=bytearray(obj);wc=bytearray(ctrl);rd=set();wr=set();args=[base,SRC]
    offsets=[16] if v==USER else [8,32]
    ptrs=[CTRL if mode&(1<<k) else 0 for k in range(len(offsets))]
    ptr=any(ptrs)
    for off,p in zip(offsets,ptrs):
        sd.put(src,off,p,8);sd.put(want,off,p,8)
        rd|=sd.span(SRC+off,8)|sd.span(base+off,8);wr|=sd.span(base+off,8)
    if ptr:rd|=sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4);sd.put(wc,8,count+sum(bool(p) for p in ptrs),4)
    off=24 if v==USER else 40
    src[off:off+24]=bytes(24);want[off:off+24]=bytes(24)
    rd|=sd.span(SRC+off,16)|sd.span(base+off,8);wr|=sd.span(base+off,24)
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
    assert trace.count(CAS)==sum(bool(p) for p in ptrs)
    expected=[];flags=iter(ptrs)
    def walk(at,active=False):
        expected.append(at)
        if at==STRING:active=bool(next(flags))
        for rec in edges[at]:
            t=rec["target_va"]
            if t!=CAS or active:walk(t,active)
    walk(v)
    assert next(flags,None) is None
    assert [pc for pc in trace if pc in raw]==expected,(hex(v),seed)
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
        raw,edges,dead,rows=derive(i)
        cases=[];models=[]
        with (out/"user_info_copy_fixtures.txt").open("w") as f:
            f.write("gt403-user-info-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],closure_only=sorted(CLOSURE_ONLY),dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"user_info_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
