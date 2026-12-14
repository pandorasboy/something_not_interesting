#!/usr/bin/env python3
"""Offline BGFX discard: direct context pointer, encoder pointer and actual
324-byte encoder state reset. Immutable original constant bytes; initialized
synthetic context and encoder. No live driver, rendering or lifetime claim."""
import argparse,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,relocation
from vector_capacity_families import asm
from frontier185p import load,eligible,DELTA
GROUP="4c140e6a7426768e82ec576ba261a055775622e93db81f72f7479219bd499fa4"
ROOTS={0x16cc970,0x16d0c90}
DISCARD=0x16b98a4
SLOT=0x1f21a58
LITERALS=((0x189fcb0,16),(0x189fcc0,16),(0x189fc50,8))
CASES=32
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(data,current,rank,prior):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    def exact(r):
        v=r["va"];n=r["size"]
        assert {k for k,_ in symbols[v]}=={n} and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);assert digest(b)==r["body_sha256"] and r["aliases"]==sorted(s for _,s in symbols[v]) and not image.overlaps_reloc(v,n)
        assert r["name"]==current[v]["name"] and not r["indirect_sites"]
        return b
    dr,=[r for r in rank["bounded_direct_dependencies"] if r["va"]==DISCARD]
    db=exact(dr);assert len(db)==324 and digest(db)=="5ea1c5818eb7f2921c74fcf739567c62a73c1c6678fa976a3f75751e8fd5108d"
    assert not dr["edges"] and current[DISCARD]["machine_lift"] and asm(db,DISCARD)==[(a["mnemonic"],a["operands"]) for a in dr["asm"]]
    literals=[]
    for at,n in LITERALS:
        b=image.immutable(at,n);assert b is not None and len(b)==n
        literals.append(dict(va=at,size=n,bytes=b.hex(),sha256=digest(b),classification=image.classify(at,n)))
    seg=image.segment(SLOT,8);sec=image.section(SLOT,8)
    assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None and image.sections[sec][2]&3==3
    assert relocation(image,SLOT) is None and not image.overlaps_reloc(SLOT,8)
    initial=image.file_bytes(SLOT,8);assert initial==bytes(8) or (initial is None and SLOT>=seg[1] and image.sections[sec][1]==8)
    names=[s for s in image.symbols if s["section"]==sec and s["size"] and s["va"]<SLOT+8 and SLOT<s["va"]+s["size"]]
    assert all(s["va"]<=SLOT and SLOT+8<=s["va"]+s["size"] and s["info"]&15==1 for s in names)
    ctx=dict(slot=SLOT,classification=image.classify(SLOT,8),section=image.names[sec],initial="zero_fill" if initial is None else initial.hex(),containing_symbols=names,synthetic_pointer=True)
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert g["size"]==20 and {r["va"] for r in g["members"]}==ROOTS
    ds={};raws={DISCARD:db}
    for r in g["members"]:
        v=r["va"];assert eligible(current,prior,v)
        b=exact(r);words=list(struct.unpack("<5I",b));w=words[0]
        assert w&0x9f00001f==0x90000008
        page=(v&~4095)+(mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)<<12)
        assert words[1]==0x91294108 and words[2]==0xf9400508 and words[3]==0xf941ed00
        assert page+0xa50+8==SLOT
        e,=r["edges"];rec=e["binding"]
        assert e["offset"]==16 and e["kind"]=="tail" and rec["kind"]=="defined_plt" and rec["target_va"]==DISCARD and rec["symbol"]=="_ZN4bgfx11EncoderImpl7discardEv"
        assert words[4]&0xfc000000==0x14000000 and v+16+4*mc.lift.sign_value(words[4]&0x3ffffff,26)==rec["branch_va"]
        assert rec==mc.STUBS[rec["branch_va"]] and image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        words[0]&=0x9f00001f;words[4]&=0xfc000000
        assert digest(struct.pack("<5I",*words))==GROUP
        ds[v]=dict(va=v,name=r["name"],body_sha256=digest(b),reset_sha256=digest(db),binding=rec,context=ctx,literals=literals)
        raws[v]=b
    return ds,raws
def reset(obj,literals):
    out=bytearray(obj);written=set()
    def write(at,b):out[at:at+len(b)]=b;written.update(range(at,at+len(b)))
    def put(at,value,n):write(at,value.to_bytes(n,"little"))
    for at,n,val in ((0x88,8,0),(0x98,8,0),(0x68,4,1),(0x18d,1,0),(0x18,8,0xffffffff00000000),(0x78,1,255),(0x7a,8,0xffffffffffffffff),(0xaa,2,0xff00),(0x48,8,0),(0x50,8,0),(0x90,4,0),(0xa8,2,0),(0x74,4,0xffff),(0x94,2,0xffff),(0xa0,4,0),(0xa4,4,0xffff0000),(0x160,4,0)):
        put(at,val,n)
    for at,b in zip((0x38,0x58,0x6c),literals):write(at,b)
    for i in range(15):
        put(0xac+12*i,0,4);put(0xb0+12*i,0xffff,2);put(0xb2+12*i,0,1)
    return out,written
def fixture(v,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);ctx=0x1300100+0x2000*(seed//8);enc=0x1100100+0x2000*((seed//2)%4)
    obj=bytes((i*13+seed*17)&255 for i in range(0x1a0));context=bytearray((i*11+seed*7)&255 for i in range(0x400))
    sd.put(context,0x3d8,enc,8);g=struct.pack("<Q",ctx)
    literals=[bytes.fromhex(r["bytes"]) for r in d["literals"]]
    extra={bias+r["va"]:b for r,b in zip(d["literals"],literals)}
    want,written=reset(obj,literals);rd=sd.span(bias+SLOT,8)|sd.span(ctx+0x3d8,8);wr={enc+i for i in written}
    rec=d["binding"];closure={DISCARD:raws[DISCARD],rec["branch_va"]:b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])};slots={rec["slot_va"]:DISCARD}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raws[v],seed,[],{bias+SLOT:g,ctx:bytes(context),enc:obj},rd,rd,wr,wr,extra,closure,slots,qargs={})
    assert bytes(u.mem_read(enc,len(obj)))==want and bytes(u.mem_read(ctx,len(context)))==context and bytes(u.mem_read(bias+SLOT,8))==g
    assert trace==list(range(v,v+20,4))+list(range(rec["branch_va"],rec["branch_va"]+16,4))+list(range(DISCARD,DISCARD+324,4))
    assert imm==sorted((r["va"]+i,x) for r,b in zip(d["literals"],literals) for i,x in enumerate(b)) and not tls and fpsr==0
    assert slot_reads==list(range(rec["slot_va"],rec["slot_va"]+8))
    vals=[v,seed,*b"".join(literals),*obj];out=list(want)
    return vals+out,dict(seed=seed,bias=bias,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,immutable_reads=imm,slot_reads=slot_reads)
def generate(a):
    current,rank,prior,_,_=load(a);ds,raws=derive(a.elf.read_bytes(),current,rank,prior)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"bgfx_discard_wrappers_fixtures.txt").open("w") as f:
        f.write("gt403-bgfx-discard-wrappers-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(v,d,s,raws) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,native_cases=CASES,case_evidence=[e for _,e in batch]))
            for vals,_ in batch:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"bgfx_discard_wrappers_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","two-string","two-deque","custom","final-deque","layouts","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
