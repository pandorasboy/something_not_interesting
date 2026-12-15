#!/usr/bin/env python3
"""Scalar/vector pairs, facade/AsyncResult pairs, and byte uninitialized copy.
Original normal empty-storage/positive-retain paths only. No nonempty vector
copy, allocation, release, unwind, callback execution, or object lifetime."""
import argparse,csv,json,pathlib,struct,traceback
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16893755918
PARENT_SHA="bd9a0e251b694525b2a7a8043a27677f4dc31ccbdf31315146c629727bcb71bf"
PARENT_SUMMARY="7b14431e5bc8f4d2b4e1dae38f970dec4e51742fd8034499aeb0015683a19ab8"
INSPECTION=16895210272
INS_SHA="aea5f3c46989dfdafadc0991e144e37737806d69aa663f802d81bd574c22b12e"
VECTORS={0x15873cc,0x1665f80,0x15617c4}
FACADES={0x157172c,0x1571aa8}
BYTE=0x16684c4
ROOTS=VECTORS|FACADES|{BYTE}
CAS=0x140614c
SRC=0x900100;SRC2=0xc00100;CTRL=(0xa00100,0xb00100);SIZE=128
SKIP={0x152b914:{152,160},0x15b8654:{152,160},0x15777f8:{44,56,72,80,132,140,144,160,164},0x15b87a0:{44,56,72,80,132,140,144,160,164},0x15c9c90:{36},0x15b83e8:{36},0x145278c:{88,96},0x1655e6c:{60}}
SPEC={
0x15873cc:((52,0x146e390),),0x1665f80:((52,0x15617a0),),0x15617c4:((48,0x15617a0),),0x157172c:((48,0x145278c),),0x1571aa8:((48,0x145278c),),0x16684c4:((40,0x168058c),),
0x146e390:((24,0x152b914),),0x15617a0:((24,0x15b8654),),0x145278c:((28,0x1407a04),(72,0x151fcf0)),0x168058c:((32,0x159741c),),
0x152b914:((32,0x1577464),(44,0x15777b0),(48,0x157779c),(64,0x15777c4),(72,0x15774e4),(84,0x1577518),(104,0x1576d10),(124,0x15777f8)),
0x15b8654:((32,0x1561844),(44,0x160a040),(48,0x160a02c),(64,0x160a054),(72,0x1513dc4),(84,0x1513df8),(104,0x1561194),(124,0x15b87a0)),
0x1407a04:((56,0x151131c),),0x151fcf0:((28,0x15673f0),(44,0x15674a0)),0x159741c:((28,0x15e8094),(40,0x15e8094),(56,0x15e80b4)),
0x15777c4:((28,0x15c9e14),(40,0x15c9e50)),0x15774e4:((32,0x15c9c6c),),0x1577518:((32,0x15c9c6c),),0x15777f8:((104,0x15c9ebc),),
0x160a054:((28,0x1609d68),(40,0x163e708)),0x1513dc4:((32,0x1561010),),0x1513df8:((32,0x1561010),),0x15b87a0:((104,0x1513e2c),),
0x151131c:((28,0x155dd98),(44,0x155de48)),0x15673f0:((124,CAS),),0x15e8094:((16,0x1629f44),),0x15e80b4:((28,0x1629f58),(40,0x1629f58),(52,0x1629f58),(68,0x1629f78)),
0x15c9e14:((24,0x16184f8),),0x15c9e50:((24,0x15c9c90),),0x15c9ebc:((24,0x161850c),(36,0x161850c)),0x1609d68:((24,0x163e600),),0x163e708:((24,0x15b83e8),),0x1513e2c:((24,0x1561034),(36,0x1561034)),
0x155dd98:((124,CAS),),0x1629f58:((16,0x1629f44),),0x1629f78:((40,0x1655e6c),)}
for v in {t for seq in SPEC.values() for _,t in seq}:SPEC.setdefault(v,())
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==156 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4992
    assert summary["verified_union_count"]==31011 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and set(SPEC)-ROOTS<=base|set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED and len(SPEC)==57
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"post188-pair-copy-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and set(ins["roots"])==ROOTS and len(ins["bodies"])==209 and ins["source_catalog_artifact"]==baseline.CATALOG and ins["source_inventory_sha256"]==baseline.INV_SHA
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==209
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set();points={};inactive={}
    types=rb.unique_defined(image,"_ZTI");vt=rb.unique_defined(image,"_ZTV")
    for v in sorted(SPEC):
        r=rows[v];body=proof.exact(r);raw[v]=body
        assert v in defined and len(body)==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,len(body))
        if v in ROOTS:
            proof.new(r)
            assert len(r["aliases"])== (1 if v==BYTE else 2)
            if v!=BYTE:assert r["aliases"][0].replace("C1E","C2E",1)==r["aliases"][1]
        di=list(dis.disasm(body,v));assert len(di)*4==len(body) and [[x.mnemonic,x.op_str] for x in di]==r["asm"]
        assert not any(x.mnemonic in ("br","blr") for x in di)
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(body)}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive[v]=[]
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",body,off)
            assert rec and rec==mc.STUBS[e["target"]] and di[off//4].mnemonic=="bl" and w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
            if rec["kind"]=="defined_plt":assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            else:assert v==0x1655e6c and off==60 and rec["kind"]=="import_plt" and rec["symbol"]=="memmove"
            if off in SKIP.get(v,set()):dead.add(v+off);inactive[v].append(e)
            else:assert rec["kind"]=="defined_plt";active.append((off,rec))
        assert tuple((o,x["target_va"]) for o,x in active)==SPEC[v] and {x["offset"] for x in inactive[v]}==SKIP.get(v,set())
        edges[v]=[x for _,x in active]
        refs=[x.address-v for x in di if x.mnemonic in ("adrp","adr")]
        if v in (0x1407a04,0x145278c):
            ao=20 if v==0x1407a04 else 36;assert refs==[ao]
            aw,lw=struct.unpack_from("<II",body,ao)
            assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
            imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
            name="_ZTVN11ubiservices15AsyncResultBaseE" if v==0x1407a04 else "_ZTVN11ubiservices11AsyncResultIPvEE"
            got=rb.exact_pointer(image,slot,{name:vt[name]});assert got and got["binding"]!="external_symbol_identity"
            at=vt[name]["va"];rt="_ZTI"+name[4:]
            tr=rb.exact_pointer(image,at+8,{rt:types[rt]})
            assert tr and tr["binding"]!="external_symbol_identity" and rt in proof.types and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and vt[name]["size"]>=24
            assert struct.unpack_from("<II",body,ao+8)==(0x91004021,0xf9000001)
            points[v]=dict(got=slot,table=at,point=at+16,rtti=rt,relocation=got,rtti_relocation=tr,store_offset=ao+12)
        else:assert not refs
    path=proof.path(points[0x145278c]["rtti"],points[0x1407a04]["rtti"]);assert path
    assert set(raw)==set(SPEC)
    return raw,edges,dead,rows,inactive,points,path
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));src2=bytearray((j*19+seed*3)&255 for j in range(SIZE));ctrl=[bytearray((j*7+seed*11+k)&255 for j in range(32)) for k in range(2)]
    want=bytearray(obj);wc=[bytearray(c) for c in ctrl];rd=set();wr=set();ptrs=[];final=0
    args=[base,SRC,SRC2]
    if v in VECTORS:
        separate=v==0x15617c4;so=0 if separate else 8;sb=src2 if separate else src;sp=SRC2 if separate else SRC
        if not separate:args=[base,SRC]
        value=(0,1,0xffffffff,0x80000000,0x12345678,0xabcdef01,7,0x7fffffff)[mode%8]
        sd.put(src,0,value,4);sd.put(want,0,value,4)
        sb[so:so+24]=bytes(24);want[8:32]=bytes(24)
        rd=sd.span(SRC,4)|sd.span(sp+so,16)|sd.span(base+8,8);wr=sd.span(base,4)|sd.span(base+8,24)
    elif v in FACADES:
        key=0 if mode&1==0 else base+96;sd.put(src,0,key,8);sd.put(want,0,key,8)
        final=bias+points[0x145278c]["point"];sd.put(src2,0,final,8);sd.put(want,8,final,8)
        ptrs=[CTRL[k] if mode&(1<<k) else 0 for k in range(2)]
        rd=sd.span(SRC,8)|sd.span(SRC2+8,16)|sd.span(base+16,16);wr=sd.span(base,32)
        for k,p in enumerate(ptrs):
            count=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31)[mode%8]
            sd.put(ctrl[k],8,count,4);sd.put(wc[k],8,count+bool(p),4)
            sd.put(src2,8+8*k,p,8);sd.put(want,16+8*k,p,8)
            if p:rd|=sd.span(p+8,4);wr|=sd.span(p+8,4)
    else:
        first=(0,SRC,SRC+8,SRC+32)[mode%4];final=(0,base,base+8,base+32)[mode//4]
        args=[first,first,final]
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        if at in points:slots[points[at]["got"]]=points[at]["table"]
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS and not any(ptrs):continue
            plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            assert slots.get(rec["slot_va"],t)==t
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    regions={base:bytes(obj),SRC:bytes(src),SRC2:bytes(src2),CTRL[0]:bytes(ctrl[0]),CTRL[1]:bytes(ctrl[1])}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src and bytes(u.mem_read(SRC2,SIZE))==src2
    assert all(bytes(u.mem_read(p,32))==wc[k] for k,p in enumerate(CTRL))
    assert slot_reads==sorted(a+j for a in slots for j in range(8)) and not set(trace)&dead
    assert trace.count(CAS)==sum(bool(p) for p in ptrs)
    expected=[]
    def walk(at):
        expected.append(at)
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS:
                k=0 if at==0x155dd98 else 1
                if not ptrs[k]:continue
            walk(t)
    walk(v);assert [pc for pc in trace if pc in raw]==expected,(hex(v),seed)
    if v in FACADES:
        stores=[q+points[q]["store_offset"] for q in (0x1407a04,0x145278c)]
        assert [pc for pc in trace if pc in stores]==stores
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
    result_ptr=u.reg_read(mc.ac.UC_ARM64_REG_X0) if v==BYTE else 0
    if v==BYTE:assert result_ptr==final
    vals=[v,seed,base,SRC,SRC2,*CTRL,final,*([*args,0] if len(args)==2 else args),*obj,*src,*src2,*ctrl[0],*ctrl[1]]
    result=[result_ptr,*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*u.mem_read(SRC2,SIZE),*u.mem_read(CTRL[0],32),*u.mem_read(CTRL[1],32)]
    return vals+result,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,args=args,inputs=vals,result=result)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows,inactive,points,path=derive(i)
        cases=[]
        with (out/"pair_byte_copy_fixtures.txt").open("w") as f:
            f.write("gt403-pair-byte-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);print(*(f"{n:x}" for n in vals),file=f)
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=[dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])) for v in sorted(ROOTS)],rejected=[],closure_only=[],dead=sorted(dead),points=points,rtti_path=path,bodies=[dict(va=v,body_sha256=rb.digest(raw[v]),edges=edges[v],inactive=inactive[v]) for v in sorted(raw)],cases=cases)
        (out/"pair_byte_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
