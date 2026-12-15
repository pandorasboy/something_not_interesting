#!/usr/bin/env python3
"""Actual typed Id plus empty vector or empty tree pair copy. Initialized distinct source and destination, null-storage vectors, self-linked empty headers, null or positive nonoverflowing String controls. No nonempty allocation, unwind, disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16886660627
PARENT_SHA="3fb200745c96434e6d5751f09caff83af840fea50a63316148f22e1b8ac05d15"
PARENT_SUMMARY="5833f5c9dbefab6a879b82be5bc557588ee4c87a16c3fdb284dd4b5ed0168426"
INSPECTION=16886476543
INS_SHA="647fc31551163f247898ee71b52a9afdc4445325fbacf5fe39bc11e1cf3bd589"
TREES={0x155c17c:24,0x1662620:24,0x167b508:16}
VECTORS={0x155b758:0x155b6dc,0x1661ff4:0x155b6dc,0x1675618:0x14cff10,0x1678238:0x14623b0}
ROOTS=set(TREES)|set(VECTORS)
SPACE={0x1678238,0x167b508}
STRING=0x1443348
CAS=0x140614c
SRC=0x900100
SRC2=0xc00100
CTRL=0xa00100
SIZE=128
CLOSURE_ONLY={0x160419c}
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==61 and set(ledger)==baseline.ROOTS<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==1952
    assert summary["verified_union_count"]==30916 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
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
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==1090 and ROOTS<=set(ins["roots"])
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set()
    skip={**{v:{68,76} for v in ROOTS},**{v:{152,160} for v in (0x15b26f0,0x154b5e8,0x1525b68)},**{v:{36} for v in (0x1603f74,0x15ecf24,0x15c552c)},**{v:{44,56,72,80,132,140,144,160,164} for v in (0x160419c,0x159d104,0x1570e40)},**{v:{88,100,112,128,140,152,160,172,184,192} for v in (0x1604c84,0x163615c)}}
    spec={v:((0x1413038 if v in SPACE else 0x1412f3c),t) for v,t in {**VECTORS,0x155c17c:0x155c0f4,0x1662620:0x155c0f4,0x167b508:0x15acd30}.items()}
    spec.update({0x1412f3c:(0x140a6e0,),0x1413038:(0x140a6e0,),0x140a6e0:(STRING,),STRING:(0x14061b8,0x151cfd0),0x151cfd0:(0x15693fc,0x122962c),0x15693fc:(CAS,),0x155b6dc:(0x15b26f0,),0x14cff10:(0x154b5e8,),0x14623b0:(0x1525b68,),
    0x15b26f0:(0x16040a0,0x16040ec,0x16040d8,0x1604100,0x1604134,0x1604168,0x15b268c,0x160419c),0x1604100:(0x1639e44,0x1639e80),0x1639e44:(0x1661f64,),0x1639e80:(0x1603f74,),0x1604134:(0x1639ee4,),0x1604168:(0x1639ee4,),0x160419c:(0x1639f08,),0x1639f08:(0x1661f78,0x1661f78),
    0x154b5e8:(0x154c088,0x159d0bc,0x159d0a8,0x159d0d0,0x159c0f0,0x159c124,0x159c054,0x159d104),0x159d0d0:(0x15edb88,0x15edbc4),0x15edb88:(0x162c808,),0x15edbc4:(0x15ecf24,),0x159c0f0:(0x15ecff4,),0x159c124:(0x15ecff4,),0x159d104:(0x159e8c4,),0x159e8c4:(0x15edd0c,0x15edd0c),
    0x1525b68:(0x154da44,0x1570d84,0x1570d70,0x1570d98,0x1541a9c,0x1541ad0,0x1570e2c,0x1570e40),0x1570d98:(0x15c542c,0x15c5468),0x15c542c:(0x1614464,),0x15c5468:(0x15c552c,),0x1541a9c:(0x1593804,),0x1541ad0:(0x1593804,),0x1570e40:(0x1541b04,),0x1541b04:(0x1593828,0x1593828),
    0x155c0f4:(0x155c0d0,),0x155c0d0:(0x15b2fb0,),0x15b2fb0:(0x1604c84,),0x1604c84:(0x163a79c,0x163a788,0x1639480,0x1603870),0x1639480:(0x1661a50,0x1661a64),
    0x15acd30:(0x15fdbb0,),0x15fdbb0:(0x163615c,),0x163615c:(0x165a2b4,0x165fb68,0x162e86c,0x15fe17c),0x162e86c:(0x165a260,0x165a274)})
    for t in {t for targets in spec.values() for t in targets}:spec.setdefault(t,())
    assert len(spec)==86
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
            proof.new(r);aliases=r["aliases"];assert len(aliases)==2 and (aliases[0].replace("C1I","C2I",1) if v in (0x155b758,0x155c17c) else aliases[0].replace("C1E","C2E",1))==aliases[1]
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
            assert len(b)==92 and inactive==["_ZN11ubiservices7SpaceIdD1Ev" if v in SPACE else "_ZN11ubiservices9ProfileIdD1Ev","_Unwind_Resume"]
            assert [e["offset"] for e in r["edges"]]==[28,52,68,76]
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
    sd.put(ctrl,8,count,4);ptr=CTRL if mode&1 else 0
    want=bytearray(obj);wc=bytearray(ctrl);rd=set();wr=set();args=[base,SRC]
    sd.put(src,8,ptr,8);sd.put(want,8,ptr,8)
    rd|=sd.span(SRC+8,8)|sd.span(base+8,8);wr|=sd.span(base+8,8)
    if ptr:rd|=sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4);sd.put(wc,8,count+1,4)
    if v in TREES:
        off=TREES[v]
        for b,p in ((src,SRC),(want,base)):
            sd.put(b,off+8,0,4);sd.put(b,off+16,0,8);sd.put(b,off+24,p+off+8,8);sd.put(b,off+32,p+off+8,8);sd.put(b,off+40,0,8)
        rd|=sd.span(SRC+off+16,8);wr|=sd.span(base+off+8,4)|sd.span(base+off+16,32)
    else:
        src[16:40]=bytes(24);want[16:40]=bytes(24)
        rd|=sd.span(SRC+16,16)|sd.span(base+16,8);wr|=sd.span(base+16,24)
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
    expected=[]
    def walk(at):
        expected.append(at)
        for rec in edges[at]:
            t=rec["target_va"]
            if t!=CAS or ptr:walk(t)
    walk(v)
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
        with (out/"id_container_copy_fixtures.txt").open("w") as f:
            f.write("gt403-id-container-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],closure_only=sorted(CLOSURE_ONLY),dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"id_container_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
