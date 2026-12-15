#!/usr/bin/env python3
"""Actual typed pair construction from separate member references.
Nullable retained String controls and empty null-storage vectors or empty
self-linked trees; distinct initialized storage, no allocation/unwind/disposal.
"""
import argparse,csv,json,pathlib,struct,tempfile,traceback
import id_container_copy as h
import user_info_copy as uinfo
import empty_copy_wrappers as m
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
baseline=h.baseline;rb=h.rb;mc=h.mc;sd=h.sd
PARENT=16892582692
PARENT_SHA="e9303613da2af69d0cde51300736febfee04e020232f7c610bae0bd5276c407c"
PARENT_SUMMARY="8eaf8e6b136d5d51b279b6c735b1f8a1a2f941ae2ede7b05a5d1ce205a0fb57c"
INSPECTION=h.INSPECTION
GROUP="68035c96398c0c5686ad4368fc93bde8579c01413931abc6fb9cb034ccaf7792"
SPECS={0x155b700:(0x1412f3c,0x155b6dc),0x155c124:(0x1412f3c,0x155c0f4),0x1596828:(0x14bab90,0x15967bc),0x159bc04:(0x1412f3c,0x14cff10),0x15a1240:(0x1413038,0x14623b0),0x15acd54:(0x1413038,0x15acd30),0x15b1878:(0x1412f3c,0x155c0f4)}
ROOTS=set(SPECS)
TREES={0x155c124:8,0x15b1878:8,0x15acd54:0}
USER=0x1596828
STRING=h.STRING;CAS=h.CAS
SRC=h.SRC;SRC2=h.SRC2;CTRL=h.CTRL;SIZE=h.SIZE
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==143 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4576
    assert summary["verified_union_count"]==30998 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def historical(i,module,folder):
    # Re-derive the exact old closures with their original pinned parents,
    # never substitute the newer ledger into historical verification.
    with tempfile.TemporaryDirectory(prefix="gt403-legacy-closure-") as tmp:
        path=pathlib.Path(tmp)
        for name in ("libgrowtopia.so","catalog","rank","inspection"):
            (path/name).symlink_to(i/name)
        (path/"latest").symlink_to(i/folder)
        return module.derive(path)
def derive(i):
    i=i.resolve()
    current,defined,base,ledger,rank=read(i)
    known=base|set(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    # Prior drivers prove every active original body, exact bytes and
    # active/dead PLT edges using the pinned constructor inspection.
    raw0={};edges0={};dead=set()
    for module,folder in ((h,"historical61"),(uinfo,"historical68")):
        rr,ee,dd,_=historical(i,module,folder)
        for v in rr:
            if v in raw0:assert raw0[v]==rr[v] and edges0[v]==ee[v]
            raw0[v]=rr[v];edges0[v]=ee[v]
        dead.update(dd)
    assert set(raw0)<=known
    image,text,symbols=sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert {r["va"] for r in g["members"]}==ROOTS|{0x15a2808,0x15a2bf0,0x1556bb4,0x159c6f0}
    assert len(g["members"])==11 and {0x1556bb4,0x159c6f0}<=known and not {0x15a2808,0x15a2bf0}&known
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    raw={};edges={};rows={};inactive={}
    def include(v):
        if v in raw:return
        assert v in known
        raw[v]=raw0[v];edges[v]=edges0[v]
        for rec in edges[v]:include(rec["target_va"])
    for r in g["members"]:
        v=r["va"]
        if v not in ROOTS:continue
        proof.new(r);b=proof.exact(r);raw[v]=b;rows[v]=r
        assert len(b)==88==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,len(b))
        aliases=r["aliases"];assert len(aliases)==2 and (aliases[0].replace("C1I","C2I",1) if "C1I" in aliases[0] else aliases[0].replace("C1E","C2E",1))==aliases[1]
        assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        di=list(dis.disasm(b,v));assert len(di)==22
        asm=[dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]
        for x,t in zip(asm,g["representative_asm"]):
            assert x["offset"]==t["offset"] and x["mnemonic"]==t["mnemonic"]
            if x["offset"]==52:assert di[13].operands[0].imm==v+76
            elif x["offset"] not in (32,48,64,72):assert x==t
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+len(b)}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]} and set(actual)=={32,48,64,72}
        active=[];inactive[v]=[]
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",b,off)
            assert e["kind"]=="call" and rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt"
            assert di[off//4].mnemonic=="bl" and w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
            assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            if off in (64,72):
                dead.add(v+off);inactive[v].append(e)
            else:active.append(rec)
        assert tuple(e["target_va"] for e in active)==SPECS[v]
        assert inactive[v][1]["binding"]["symbol"]=="_Unwind_Resume"
        expected_dtor={0x1412f3c:"_ZN11ubiservices9ProfileIdD1Ev",0x1413038:"_ZN11ubiservices7SpaceIdD1Ev",0x14bab90:"_ZN11ubiservices6UserIdD1Ev"}[SPECS[v][0]]
        assert inactive[v][0]["binding"]["symbol"]==expected_dtor
        edges[v]=active
        for e in active:include(e["target_va"])
    assert set(rows)==ROOTS and set(raw)-ROOTS<=known
    dead={pc for pc in dead if any(v<=pc<v+len(b) for v,b in raw.items())}
    return raw,edges,dead,rows,inactive
def fixture(v,seed,raw,edges,dead):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE));src=bytearray((j*11+seed*7)&255 for j in range(SIZE));src2=bytearray((j*19+seed*3)&255 for j in range(SIZE));ctrl=bytearray((j*7+seed*11)&255 for j in range(32))
    count=(1,2,7,17,0x7ffffff0,0x7ffffffa,0x7ffffffb,31,3,5,11,101,0x10000,0x100000,0x7ffffffc,99)[mode]
    sd.put(ctrl,8,count,4);want=bytearray(obj);wc=bytearray(ctrl);rd=set();wr=set()
    args=[base,SRC,SRC2]
    fields=[(src,SRC,8,8)]
    if v==USER:fields.append((src2,SRC2,16,32))
    ptrs=[CTRL if mode&(1<<k) else 0 for k in range(len(fields))]
    ptr=any(ptrs)
    for (buf,addr,so,do),p in zip(fields,ptrs):
        sd.put(buf,so,p,8);sd.put(want,do,p,8)
        rd|=sd.span(addr+so,8)|sd.span(base+do,8);wr|=sd.span(base+do,8)
    if ptr:rd|=sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4);sd.put(wc,8,count+sum(bool(p) for p in ptrs),4)
    if v in TREES:
        so=TREES[v];do=so+16
        for b,p,off in ((src2,SRC2,so),(want,base,do)):
            sd.put(b,off+8,0,4);sd.put(b,off+16,0,8);sd.put(b,off+24,p+off+8,8);sd.put(b,off+32,p+off+8,8);sd.put(b,off+40,0,8)
        rd|=sd.span(SRC2+so+16,8);wr|=sd.span(base+do+8,4)|sd.span(base+do+16,32)
    else:
        so=24 if v==USER else 0;do=so+16
        src2[so:so+24]=bytes(24);want[do:do+24]=bytes(24)
        rd|=sd.span(SRC2+so,16)|sd.span(base+do,8);wr|=sd.span(base+do,24)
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
    walk(v);assert next(flags,None) is None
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
        raw,edges,dead,rows,inactive=derive(i)
        cases=[];models=[]
        with (out/"id_separate_pair_fixtures.txt").open("w") as f:
            f.write("gt403-id-separate-pair-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,edges,dead);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
                models.append(dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v]),inactive_edges=inactive[v]))
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,historical_parents=[h.PARENT,uinfo.PARENT],models=models,rejected=[],closure_only=[],dead=sorted(dead),bodies=[dict(va=v,body_sha256=rb.digest(b),edges=edges[v]) for v,b in sorted(raw.items())],cases=cases)
        (out/"id_separate_pair_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(models)} roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
