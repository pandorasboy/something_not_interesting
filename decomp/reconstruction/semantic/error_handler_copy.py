#!/usr/bin/env python3
"""Error-handler copy construction and direct empty-range helpers. Exact native closure; no allocation, unwind or concurrent execution."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
sd=rb.sd
mc=rb.mc
PARENT=16872110001
PARENT_SHA="d451c40870f4c213ca3cd2811b88d33bba1e24b4061bd838566cf123046fd557"
PARENT_SUMMARY="6e38985a7b11adc36147bb0256e07f37abdc019aa8ea23cb73186db5f44956b2"
INSPECTION=16871445324
INS_SHA="1dae48a2c72c0b566972fc92915a8a4ea8460c003e031dd5f2547b604e16c569"
SESSION=0x14633ac
IDENTITY=0x146333c
REST=0x14105e4
TREE=0x1571220
EMPTY=0x1591720
ROOTS=(SESSION,IDENTITY,TREE,EMPTY)
SOURCE=0x900100
SIZE=128
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==221 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==7072
    assert summary["verified_union_count"]==30769 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert set(ROOTS)<=defined-base-set(ledger) and not (base|set(ledger)|set(ROOTS))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"forwarding-constructor-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==mc.lift.SHA and ins["coverage_credit"]==0 and len(ins["roots"])==29 and len(ins["bodies"])==764
    rows={r["va"]:r for r in ins["bodies"]};assert len(rows)==764
    assert SESSION in ins["roots"]
    group=proof.groups["336248a282a9bce8299934014289c09dc14d4d02a3c176e77a72e7fd244d6d06"]
    assert SESSION in {r["va"] for r in group["members"]}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};dead=set();points={}
    skip={IDENTITY:{88,96},TREE:{88,100,112,128,140,152,160,172,184,192},EMPTY:{44,56,72,80,132,140,144,160,164}}
    spec={SESSION:(IDENTITY,),IDENTITY:(REST,0x1463318),REST:(),0x1463318:(0x1525fb4,),0x1525fb4:(TREE,),TREE:(0x15c5754,0x15c5740,0x15c5768,0x15c57c0),0x15c5768:(0x16145ec,0x1614600),EMPTY:(0x1541698,),0x1541698:(0x15937f0,0x15937f0)}
    def visit(v):
        if v in raw:return
        r=rows[v];b=proof.exact(r);raw[v]=b
        assert v in defined and int(current[v]["symbol_extent_bytes"])==len(b) and current[v]["name"]==r["name"]
        assert [[x.mnemonic,x.op_str] for x in dis.disasm(b,v)]==r["asm"]
        actual={}
        for x in dis.disasm(b,v):
            if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b):
                actual[x.address-v]=x.operands[0].imm
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];all_edges={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert bytes.fromhex("".join(bytes.fromhex(w)[::-1].hex() for w in rec["words"]))==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            all_edges[off]=rec
            if off in skip.get(v,set()):dead.add(v+off)
            else:active.append(rec)
        assert skip.get(v,set())<=set(all_edges)
        if v in spec:assert tuple(e["target_va"] for e in active)==spec[v],(hex(v),active)
        edges[v]=active
        for e in active:visit(e["target_va"])
    for v in ROOTS:visit(v)
    for v in (SESSION,IDENTITY,REST,TREE):
        aliases=rows[v]["aliases"];assert len(aliases)==2 and aliases[0].replace("C1E","C2E",1)==aliases[1]
    assert rows[EMPTY]["aliases"]==["_ZSt22__uninitialized_copy_aIN9__gnu_cxx17__normal_iteratorIPKiSt6vectorIiN11ubiservices18ContainerAllocatorIiEEEEEPiS7_ET0_T_SC_SB_RT1_"]
    assert current[REST]["machine_lift"]=="generated"
    types=rb.unique_defined(image,"_ZTI")
    for v,ao in {SESSION:32,IDENTITY:36,REST:16}.items():
        b=raw[v];w,l=struct.unpack_from("<II",b,ao)
        assert w&0x9f00001f==0x90000001 and l&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        got=((v+ao)&~4095)+(imm<<12)+8*((l>>10)&4095)
        gp=rb.exact_pointer(image,got,proof.vt);assert gp and gp["binding"]!="external_symbol_identity"
        sym=gp["symbol"];tab=proof.vt[sym];at=tab["va"];rt="_ZTI"+sym[4:]
        owner=rows[v]["name"].split("::"+rows[v]["name"].split("::")[1]+"(",1)[0]
        assert rb.ed.virt.demangle([sym])[sym]=="vtable for "+owner
        tr=rb.exact_pointer(image,at+8,{rt:types.get(rt)})
        assert tab["size"]>=24 and at%8==0 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8) and tr and tr["binding"]!="external_symbol_identity" and rt in proof.types
        assert struct.unpack_from("<II",b,ao+8)==(0x91004021,0xf9000001)
        points[v]=dict(got=got,table=at,point=at+16,rtti=rt,owner=owner,relocation=gp,rtti_relocation=tr,store=ao+12)
    paths=[proof.path(points[a]["rtti"],points[b]["rtti"]) for a,b in [(SESSION,IDENTITY),(IDENTITY,REST)]]
    assert all(paths)
    return raw,edges,dead,points,paths,rows
def fixture(v,seed,raw,edges,dead,points):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));src=bytearray((i*11+seed*7)&255 for i in range(SIZE))
    want=bytearray(obj);rd=set();wr=set();chain=[];sourcepoint=final=0;args=[base,SOURCE];ret=0
    if v!=EMPTY:
        off=0 if v==TREE else 24
        sd.put(src,off+8,0,4);sd.put(src,off+16,0,8);sd.put(src,off+24,SOURCE+off+8,8);sd.put(src,off+32,SOURCE+off+8,8);sd.put(src,off+40,0,8)
        sd.put(want,off+8,0,4);sd.put(want,off+16,0,8);sd.put(want,off+24,base+off+8,8);sd.put(want,off+32,base+off+8,8);sd.put(want,off+40,0,8)
        wr|=sd.span(base+off+8,4)|sd.span(base+off+16,32);rd|=sd.span(SOURCE+off+16,8)
        if v!=TREE:
            chain=[REST,IDENTITY]+([SESSION] if v==SESSION else [])
            sourcepoint=bias+points[v]["point"];final=sourcepoint;sd.put(src,0,sourcepoint,8)
            sd.put(src,20,mode&1,1);sd.put(want,0,final,8);want[8:21]=src[8:21]
            rd|=sd.span(SOURCE+8,13);wr|=sd.span(base,21)
    else:
        # Valid equal iterator pair, either null empty or within guarded
        # initialized storage. Destination is never dereferenced.
        start=SOURCE+4*mode if mode&1 else 0
        ret=base+4*mode if mode&2 else 0
        args=[start,start,ret,base+96]
    slots={};closure={};bindings={};seen=set()
    def visit(at):
        if at in seen:return
        seen.add(at)
        if at!=v:closure[at]=raw[at]
        for rec in edges[at]:
            t=rec["target_va"];plt=rec["branch_va"];closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            slots[rec["slot_va"]]=t;bindings[plt]=rec;visit(t)
    visit(v)
    for at in chain:
        q=points[at];slots[q["got"]]=q["table"]
    regions={base:bytes(obj),SOURCE:bytes(src)}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(SOURCE,SIZE))==src
    assert slot_reads==sorted(a+i for a in slots for i in range(8)) and not set(trace)&dead
    stores=[at+points[at]["store"] for at in chain];assert [pc for pc in trace if pc in stores]==stores
    assert all(trace.count(at)==1 for at in chain)
    if v==EMPTY:
        assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==ret and trace.count(0x1541698)==1 and trace.count(0x15937f0)==2
    else:
        assert trace.count(TREE)==trace.count(0x15c5768)==trace.count(0x1614600)==1
    code={at+4*i:(at,w) for at,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[v,seed,base,SOURCE,sourcepoint,final,*([0,0,0,0] if v!=EMPTY else args),*obj,*src]
    result=[ret,*want,*src]
    return vals+result,dict(va=v,seed=seed,trace=trace,stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,args=args,inputs=vals,result=result)
def generate(i,out):
    out.mkdir()
    try:
        raw,edges,dead,points,paths,rows=derive(i)
        cases=[];models=[]
        with (out/"error_handler_copy_fixtures.txt").open("w") as f:
            f.write("gt403-error-handler-copy-v1\n")
            for v in ROOTS:
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead,points);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,rejected=[],points=points,paths=paths,dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"error_handler_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
