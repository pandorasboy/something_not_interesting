#!/usr/bin/env python3
"""Original scalar/member and SpaceId cache-entry copy constructors.
Distinct initialized source/destination, null-storage vectors, nullable positive
reference controls, original vptr stores and retains. No nonempty vector copy,
allocation, release, unwind, disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16895480743
PARENT_SHA="1c80bede3543ec21b0444f29729d09a85db521c206ef28fe969d8e70c448ef18"
PARENT_SUMMARY="54a3f71528495e16c4851cf2ae7f60fd80382851928db3a6a61a4690441cc077"
INSPECTION=16896116573
INS_SHA="ef19793a4aa9cde0ef6f1a5fc6e925f1121fbecf6a81ced6e40b77cc7fec8eb2"
VECTORS={0x1574b80:0x1574b5c,0x15755a8:0x1575584,0x1575fd0:0x1575fac}
FACADES={0x1669594,0x1669710}
CACHES={0x15cbf24:0x152ce18,0x15cd468:0x152e1e4,0x15cd9e4:0x152e7b8,0x15cdfd4:0x152ec10,0x15ce938:0x1477630,0x15cf5e0:0x14776fc,0x15cffdc:0x14777c8,0x15d1244:0x1530f14,0x15dd5f0:0x153aac4,0x15ebb08:0x14c657c,0x15fe528:0x14fa2e0}
ROOTS=set(VECTORS)|FACADES|set(CACHES)
CAS=0x140614c
SRC=0x900100;CTRL=(0xa00100,0xb00100,0xc00100);SIZE=128
def graph(rows):
    spec={};skip={};point_offsets={}
    def visit(v):
        if v in spec:return
        r=rows[v];n=r["size"];name=r["name"];s=set()
        if v in CACHES:
            assert n==116;s={92,100}
            assert tuple((e["offset"],e["binding"]["target_va"]) for e in r["edges"] if e["offset"] not in s)==((28,0x1413038),(52,CACHES[v]))
        elif v in FACADES or v in VECTORS:
            assert n==64 and [(e["offset"],e["binding"]["target_va"]) for e in r["edges"]]==[(52,VECTORS.get(v,0x145278c))]
        elif "::AsyncResult(" in name:
            assert n==112 and r["edges"][0]["binding"]["target_va"]==0x1407a04
            s={88,96};point_offsets[v]=36
        elif "::AsyncResultInternal(" in name:
            assert n==56 and len(r["edges"])==1 and r["edges"][0]["offset"]==24
            point_offsets[v]=32
        elif v==0x1407a04:
            assert n==68;point_offsets[v]=20
        elif "::vector(" in name:
            assert n==180;s={152,160}
        elif "__uninitialized_copy_a" in name:
            assert n==180;s={44,56,72,80,132,140,144,160,164}
        elif "::_M_allocate(" in name:
            assert n==60;s={36}
        es=r["edges"];assert s<={e["offset"] for e in es}
        if s:skip[v]=s
        spec[v]=tuple((e["offset"],e["binding"]["target_va"]) for e in es if e["offset"] not in s)
        for _,t in spec[v]:visit(t)
    for v in sorted(ROOTS):visit(v)
    assert len(spec)==138 and len(point_offsets)==24 and len(skip)==32
    return spec,skip,point_offsets
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==162 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==5184
    assert summary["verified_union_count"]==31017 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"post188-cache-copy-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and set(ins["roots"])==ROOTS and len(ins["bodies"])==274 and ins["source_catalog_artifact"]==baseline.CATALOG and ins["source_inventory_sha256"]==baseline.INV_SHA
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==274 and ins["source_delta_artifact"]==PARENT
    SPEC,SKIP,point_offsets=graph(rows)
    assert set(SPEC)-ROOTS<=base|set(ledger)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set();points={};inactive={}
    types=rb.unique_defined(image,"_ZTI");vt=rb.unique_defined(image,"_ZTV")
    for v in sorted(SPEC):
        r=rows[v];body=proof.exact(r);raw[v]=body
        assert v in defined and len(body)==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,len(body))
        if v in ROOTS:
            proof.new(r)
            assert len(r["aliases"])==2 and r["aliases"][0].replace("C1E","C2E",1)==r["aliases"][1]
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
            else:assert False, (hex(v),off,rec)
            if off in SKIP.get(v,set()):dead.add(v+off);inactive[v].append(e)
            else:assert rec["kind"]=="defined_plt";active.append((off,rec))
        assert tuple((o,x["target_va"]) for o,x in active)==SPEC[v] and {x["offset"] for x in inactive[v]}==SKIP.get(v,set())
        edges[v]=[x for _,x in active]
        refs=[x.address-v for x in di if x.mnemonic in ("adrp","adr")]
        if v in point_offsets:
            ao=point_offsets[v];assert refs==[ao]
            aw,lw=struct.unpack_from("<II",body,ao)
            assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
            imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
            got=rb.exact_pointer(image,slot,vt);assert got and got["binding"]!="external_symbol_identity"
            name=got["symbol"];owner=r["name"].split("::AsyncResultBase(" if v==0x1407a04 else "::AsyncResultInternal(" if ao==32 else "::AsyncResult(",1)[0]
            assert rb.ed.virt.demangle([name])[name]=="vtable for "+owner
            at=vt[name]["va"];rt="_ZTI"+name[4:]
            tr=rb.exact_pointer(image,at+8,{rt:types[rt]})
            assert tr and tr["binding"]!="external_symbol_identity" and rt in proof.types and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and vt[name]["size"]>=24
            assert struct.unpack_from("<II",body,ao+8)==(0x91004021,0xf9000001)
            points[v]=dict(got=slot,table=at,point=at+16,rtti=rt,relocation=got,rtti_relocation=tr,store_offset=ao+12)
        else:assert not refs
    paths={}
    for v in points:
        if v==0x1407a04:continue
        target=SPEC[v][0][1]
        path=proof.path(points[v]["rtti"],points[target]["rtti"]);assert path
        paths[v]=path
    assert set(raw)==set(SPEC)
    return raw,edges,dead,rows,inactive,points,paths
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));ctrl=[bytearray((j*7+seed*11+k)&255 for j in range(32)) for k in range(3)]
    want=bytearray(obj);wc=[bytearray(c) for c in ctrl];rd=set();wr=set();ptrs=[];final=0
    args=[base,SRC];member=0
    if v in VECTORS:
        value=(0,1,0xffffffffffffffff,0x8000000000000000,0x123456789abcdef0,0xfedcba9876543210,7,0x7fffffffffffffff)[mode%8]
        sd.put(src,0,value,8);sd.put(want,0,value,8)
        src[8:32]=bytes(24);want[8:32]=bytes(24)
        rd=sd.span(SRC,8)|sd.span(SRC+8,16)|sd.span(base+8,8);wr=sd.span(base,32)
    else:
        cache=v in CACHES;off=16 if cache else 8
        member=CACHES[v] if cache else 0x145278c
        final=bias+points[member]["point"];sd.put(src,off,final,8);sd.put(want,off,final,8)
        if cache:
            fields=[8,24,32]
            rd=sd.span(SRC+40,16);wr=sd.span(base+40,16)
            want[40:56]=src[40:56]
        else:
            fields=[16,24]
            sd.put(src,0,base+96 if mode&1 else 0,8);want[:8]=src[:8]
            rd=sd.span(SRC,8);wr=sd.span(base,8)
        rd|=set().union(*(sd.span(SRC+f,8)|sd.span(base+f,8) for f in fields));wr|=sd.span(base+off,24)
        if cache:wr|=sd.span(base+8,8)
        ptrs=[CTRL[k] if mode&(1<<k) else 0 for k in range(len(fields))]
        for k,(f,p) in enumerate(zip(fields,ptrs)):
            count=(1,2,7,17,0x7ffffffb,0x7ffffffc,0x7ffffffe,31)[mode%8]
            sd.put(ctrl[k],8,count,4);sd.put(wc[k],8,count+bool(p),4)
            sd.put(src,f,p,8);sd.put(want,f,p,8)
            if p:rd|=sd.span(p+8,4);wr|=sd.span(p+8,4)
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
    regions={base:bytes(obj),SRC:bytes(src),**{p:bytes(ctrl[k]) for k,p in enumerate(CTRL)}}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src
    assert all(bytes(u.mem_read(p,32))==wc[k] for k,p in enumerate(CTRL))
    assert slot_reads==sorted(a+j for a in slots for j in range(8)) and not set(trace)&dead
    assert trace.count(CAS)==sum(bool(p) for p in ptrs)
    expected=[]
    def walk(at):
        expected.append(at)
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS:
                if v in CACHES:k=0 if at==0x15693fc else 1 if at==0x155dd98 else 2
                else:k=0 if at==0x155dd98 else 1
                if not ptrs[k]:continue
            walk(t)
    walk(v);assert [pc for pc in trace if pc in raw]==expected,(hex(v),seed)
    if member:
        chain=[0x1407a04]+([edges[member][0]["target_va"],member] if v in CACHES else [member])
        stores=[q+points[q]["store_offset"] for q in chain]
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
    vals=[v,seed,base,SRC,*CTRL,final,*obj,*src,*[x for c in ctrl for x in c]]
    result=[*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*[x for p in CTRL for x in u.mem_read(p,32)]]
    return vals+result,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,args=args,inputs=vals,result=result)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows,inactive,points,paths=derive(i)
        cases=[]
        with (out/"cache_scalar_copy_fixtures.txt").open("w") as f:
            f.write("gt403-cache-scalar-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);print(*(f"{n:x}" for n in vals),file=f)
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=[dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])) for v in sorted(ROOTS)],rejected=[],closure_only=[],dead=sorted(dead),points=points,rtti_paths=paths,bodies=[dict(va=v,body_sha256=rb.digest(raw[v]),edges=edges[v],inactive=inactive[v]) for v in sorted(raw)],cases=cases)
        (out/"cache_scalar_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
