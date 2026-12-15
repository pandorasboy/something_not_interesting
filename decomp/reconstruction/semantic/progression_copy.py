#!/usr/bin/env python3
"""Actual progression records, typed pairs and JSON copies. Distinct initialized
objects, null-storage vectors, null or positive nonoverflowing shared counts.
Opaque JSON node identity only; no allocation, unwind, disposal or concurrency."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16877950934
PARENT_SHA="e1f692ad879c5895db2f2a7279fc365f6a40cc14bf59ce23900ebdcc591e5f76"
PARENT_SUMMARY="7ef4bdd60cd763b80fbdf0379e8c6b8177612edc4335584596ef0fcbb89f0ad7"
INSPECTION=16872528323
INS_SHA="551ef5bb18362b9e0d544905735018fe738c0fb3da157757aca56c253ce24c47"
JSON=0x142b988;OPT=0x1552c60;STAT=0x155bf40
BADGE=0x1582884;COND=0x1589780;UNIT=0x1589088;XP=0x1588980
ACT=0x15827bc;REWARD=0x1582820
STRING=0x1443348;DATE=0x1552c94;SPACE=0x1413038;BASE=0x14061c8
CAS=0x140614c;JSNAP=0x15658b0;SSNAP=0x15693fc
IMG=0x1582750;GROUP=0x1582774;ACTION=0x1582798;REQ=0x15827fc;TAG=0x1582860
VECTORS={IMG,GROUP,ACTION,REQ,TAG}
PAIRS={0x155c04c:STAT,0x1662508:STAT,0x155bff4:STAT,0x169a244:BADGE,0x169a3f0:COND,0x169a59c:UNIT,0x169a748:XP,0x164b33c:BADGE,0x164bdb0:COND,0x164c370:UNIT,0x164c930:XP}
ARGS={0x155bff4,0x164b33c,0x164bdb0,0x164c370,0x164c930}
ROOTS={JSON,OPT,STAT,BADGE,COND,UNIT,XP,ACT,REWARD}|set(PAIRS)
SRC=0x900100;SRC2=0xc00100;CTRL=(0xa00100,0xb00100,0xd00100);SIZE=320
# Explicit normal-path member call offsets and target identities.
MEMBERS={
 STAT:((40,STRING,8),(64,DATE,16),(88,DATE,28),(112,OPT,40),(136,DATE,80)),
 BADGE:((40,STRING,8),(64,STRING,16),(88,STRING,24),(112,DATE,32),(136,DATE,44),(176,IMG,64),(200,GROUP,88),(224,SPACE,112),(248,ACT,128),(272,REWARD,160),(296,REQ,192),(320,OPT,216),(344,TAG,256)),
 COND:((40,STRING,8),(64,STRING,16),(88,STRING,24),(112,DATE,32),(136,DATE,44),(176,IMG,64),(200,GROUP,88),(224,SPACE,112),(248,REQ,128),(272,REQ,152),(296,OPT,176),(320,TAG,216)),
 UNIT:((40,STRING,8),(64,STRING,16),(88,STRING,24),(144,DATE,40),(168,DATE,52),(208,IMG,72),(232,GROUP,96),(256,SPACE,120),(280,REQ,136),(304,OPT,160),(328,TAG,200)),
 XP:((40,STRING,8),(64,STRING,16),(88,STRING,24),(128,DATE,36),(152,DATE,48),(192,IMG,64),(216,GROUP,88),(240,SPACE,112),(264,REQ,128),(288,OPT,152),(312,TAG,192)),
 ACT:((52,ACTION,8),),REWARD:((52,REQ,8),),
}
SCALARS={BADGE:((56,1),),COND:((56,1),),UNIT:((32,4),(36,4),(64,1)),XP:((32,4),(60,1)),ACT:((0,1),),REWARD:((0,1),)}
SKIP={JSON:{100,108},STAT:{156,164},BADGE:{364,384,404,424,444,464,484,504,524,544,552},COND:{340,360,380,400,420,440,460,480,500,508},UNIT:{348,368,388,408,428,448,468,488,496},XP:{332,352,372,392,412,432,452,472,480}}
SKIP.update({v:({64,72} if v in ARGS else {68,76}) for v in PAIRS})
SKIP.update({v:{152,160} for v in (0x15d4464,0x15d4518,0x15d45cc,0x15d4680,0x15d4734)})
SKIP.update({v:{36} for v in (0x15dc31c,0x15dc864,0x15c6450,0x15c6774,0x15dc578)})
SKIP.update({v:{44,56,72,80,132,140,144,160,164} for v in (0x15dc358,0x15dc8a0,0x15c648c,0x15c67b0,0x15dc5b4)})
SPEC={JSON:((24,BASE),(68,0x1519748)),OPT:((24,JSON),),BASE:((16,0x14061b8),),STRING:((20,0x14061b8),(32,0x151cfd0)),0x1519748:((28,JSNAP),(44,0x1565884)),0x151cfd0:((28,SSNAP),(44,0x122962c)),JSNAP:((124,CAS),),SSNAP:((124,CAS),),SPACE:((24,0x140a6e0),),0x140a6e0:((36,STRING),)}
SPEC.update({v:tuple((o,t) for o,t,_ in m) for v,m in MEMBERS.items()})
SPEC.update({v:((32 if v in ARGS else 28,STRING),(48 if v in ARGS else 52,t)) for v,t in PAIRS.items()})
SPEC.update({IMG:((24,0x15d4464),),GROUP:((24,0x15d4518),),ACTION:((24,0x15d45cc),),REQ:((24,0x15d4680),),TAG:((24,0x15d4734),)})
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==287 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==9184
    assert summary["verified_union_count"]==30835 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert len(ROOTS)==20 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"pair-member-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and len(ins["bodies"])==382
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==382
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set()
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,len(b))
        di=list(dis.disasm(b,v));assert len(di)*4==len(b) and [[x.mnemonic,x.op_str] for x in di]==r["asm"]
        if v in ROOTS:
            proof.new(r);a=r["aliases"];assert len(a)==2 and (a[0].replace("C1I","C2I",1) if v==0x155c04c else a[0].replace("C1E","C2E",1))==a[1]
        else:assert v in base|set(ledger)
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b)}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive=[];all_edges={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"]
            assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert di[off//4].mnemonic=="bl" and di[off//4].operands[0].imm==rec["branch_va"]
            w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            all_edges[off]=rec
            if off in SKIP.get(v,set()):dead.add(v+off);inactive.append(rec["symbol"])
            else:active.append(rec)
        assert SKIP.get(v,set())<=set(all_edges)
        if v in SPEC:
            assert tuple((e["offset"],e["binding"]["target_va"]) for e in r["edges"] if e["offset"] not in SKIP.get(v,set()))==SPEC[v]
        if v in ROOTS and SKIP.get(v):assert inactive[-1]=="_Unwind_Resume" and all("D1E" in s or "D2E" in s for s in inactive[:-1])
        if v in MEMBERS:
            for off,t,o in MEMBERS[v]:
                pre=di[off//4-5:off//4]
                assert [x.mnemonic for x in pre]==["ldr","add","ldr","add","mov"]
                assert pre[1].operands[2].imm==pre[3].operands[2].imm==o
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in sorted(ROOTS):visit(v)
    types=rb.unique_defined(image,"_ZTI");points={}
    for v,ao,owner in ((BASE,24,"ubiservices::RefCountedObject"),(JSON,32,"ubiservices::Json")):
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
        points[v]=dict(got=got,table=at,point=at+16,rtti=rt,owner=owner,relocation=gp,rtti_relocation=tr,store=ao+12)
    path=proof.path(points[JSON]["rtti"],points[BASE]["rtti"]);assert path
    return raw,edges,dead,rows,points,path
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));src2=bytearray((j*19+seed*3)&255 for j in range(SIZE))
    ctrls=[bytearray((j*7+seed*11+k)&255 for j in range(32)) for k in range(3)]
    counts=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffff0,99)
    for k,c in enumerate(ctrls):sd.put(c,8,max(1,counts[mode]-k),4)
    want=bytearray(obj);wc=[bytearray(c) for c in ctrls];inputs={SRC:src,SRC2:src2}
    rd=set();wr=set();events=[];retains=[0,0];strnum=0
    point=bias+points[JSON]["point"]
    def put(d,n,value):sd.put(want,d,value,n);wr.update(sd.span(base+d,n))
    def cp(d,p,o,n,flag=False):
        if flag:sd.put(inputs[p],o,(mode+o)&1,1)
        want[d:d+n]=inputs[p][o:o+n];rd.update(sd.span(p+o,n));wr.update(sd.span(base+d,n))
    def retain(d,p,o,js=False):
        nonlocal strnum
        if js:k=2;active=bool(mode&4)
        else:k=(strnum+mode//8)%2;active=bool(mode&(1<<(strnum%2)));strnum+=1
        ptr=CTRL[k] if active else 0
        sd.put(inputs[p],o,ptr,8);put(d,8,ptr)
        rd.update(sd.span(p+o,8)|sd.span(base+d,8))
        if ptr:
            rd.update(sd.span(ptr+8,4));wr.update(sd.span(ptr+8,4))
            sd.put(wc[k],8,sd.get(wc[k],8,4)+1,4);retains[int(js)]+=1
        return ptr
    def model(t,d,p,o):
        events.append(t)
        if t==STRING:retain(d,p,o)
        elif t==DATE:
            cp(d,p,o,10);cp(d+10,p,o+10,1,True)
        elif t==SPACE:model(STRING,d+8,p,o+8)
        elif t in VECTORS:
            inputs[p][o:o+24]=bytes(24);want[d:d+24]=bytes(24)
            rd.update(sd.span(p+o,16)|sd.span(base+d,8));wr.update(sd.span(base+d,24))
        elif t==JSON:
            sd.put(inputs[p],o,point,8);sd.put(inputs[p],o+8,1+mode,4)
            put(d,8,point);put(d+8,4,0)
            ptr=retain(d+16,p,o+16,True)
            sd.put(inputs[p],o+24,ptr+16 if ptr and mode&8 else 0,8);cp(d+24,p,o+24,8)
        elif t==OPT:model(JSON,d,p,o);cp(d+32,p,o+32,1,True)
        elif t in PAIRS:
            model(STRING,d,p,o)
            model(PAIRS[t],d+8,SRC2 if t in ARGS else p,0 if t in ARGS else o+8)
        else:
            for off,t2,o2 in MEMBERS[t]:model(t2,d+o2,p,o+o2)
            for o2,n in SCALARS.get(t,()):cp(d+o2,p,o+o2,n,n==1)
    model(v,0,SRC,0)
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        for rec in edges[at]:
            t=rec["target_va"]
            if t==CAS and not retains[int(at==JSNAP)]:continue
            plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            assert slots.get(rec["slot_va"],t)==t
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    if JSON in events:
        for q in points.values():assert slots.get(q["got"],q["table"])==q["table"];slots[q["got"]]=q["table"]
    regions={base:bytes(obj),SRC:bytes(src),SRC2:bytes(src2),**{p:bytes(c) for p,c in zip(CTRL,ctrls)}}
    args=[base,SRC]+([SRC2] if v in ARGS else [])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SRC,SIZE))==src and bytes(u.mem_read(SRC2,SIZE))==src2
    for p,c in zip(CTRL,wc):assert bytes(u.mem_read(p,32))==c
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and not set(trace)&dead
    assert trace.count(CAS)==sum(retains)
    assert [t for t in trace if t in set(events)]==events,(hex(v),seed,[hex(t) for t in trace if t in set(events)],[hex(t) for t in events])
    stores=[t+points[t]["store"] for t in (BASE,JSON)]
    assert [pc for pc in trace if pc in stores]==stores*events.count(JSON)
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
    vals=[v,seed,point,*obj,*src,*src2,*[x for c in ctrls for x in c]]
    result=[*u.mem_read(base,SIZE),*u.mem_read(SRC,SIZE),*u.mem_read(SRC2,SIZE),*[x for p in CTRL for x in u.mem_read(p,32)]]
    return vals+result,dict(va=v,seed=seed,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,args=args,inputs=vals,result=result)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,rows,points,path=derive(i)
        cases=[];models=[]
        with (out/"progression_copy_fixtures.txt").open("w") as f:
            f.write("gt403-progression-copy-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],points=points,path=path,dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"progression_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
