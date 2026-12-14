#!/usr/bin/env python3
"""Original Vulkan destruction wrappers, exact direct writable context-pointer
slot and defined dispatch-variable GOT binding, with
typed synthetic driver callback (no real GPU, API driver or deallocation).
Null handle branch, nonnull device/handle/allocator forwarding, handle clear.
No general graphics context layout, live resource lifetime or concurrency."""
import argparse,hashlib,json,pathlib,re,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,relocation
from type_layout import unique_defined
from vector_capacity_families import asm
from frontier185h import load,eligible,DELTA
GROUP="9eb6e0e5ba71d7388bae4f30882188ec8050067e8369e0607efb724b29576c5d"
CASES=32
SIZE=0x778
BASE=0x1100100
CONTEXT=0x1300100
CONTEXT_SLOT=0x1f3a378
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(data,current,rank,prior):
    assert digest(data)==mc.lift.SHA and rank["coverage_credit"]==0
    image,text,symbols=sd.setup(data)
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert g["size"]==60 and len(g["members"])==15
    globals_=unique_defined(image,"_ZN4bgfx")
    def got(v,raw,ao,lo,reg):
        aw,lw=struct.unpack_from("<I",raw,ao)[0],struct.unpack_from("<I",raw,lo)[0]
        assert aw&0x9f00001f==0x90000000|reg and lw&0xffc003ff==0xf9400000|(reg<<5)|reg
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        r=relocation(image,slot);assert r and r.kind==1025 and r.addend==0,("GOT identity",hex(slot),str(r))
        s=image.symbols[r.symbol];assert s["name"] in globals_ and s==globals_[s["name"]] and s["info"]&15==1,("global identity",hex(slot),s)
        seg=image.segment(s["va"],s["size"]);assert seg and seg[4]&2 and s["section"]!=0
        assert image.sections[s["section"]][2]&3==3
        return dict(slot=slot,symbol_index=r.symbol,symbol=s,kind=r.kind,addend=r.addend)
    def context_pointer(v,b):
        aw,lw=struct.unpack_from("<I",b,16)[0],struct.unpack_from("<I",b,24)[0]
        assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        at=((v+16)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        assert at==CONTEXT_SLOT and at%8==0
        # Direct storage, not a GOT cell: exact original instructions
        # identify this slot. Confirm allocated writable extent and absence
        # of any overlapping dynamic relocation before synthetic binding.
        seg=image.segment(at,8);sec=image.section(at,8)
        assert seg and seg[4]&2 and not seg[4]&1 and seg not in image.unknown_relocation_segments and sec is not None
        assert image.sections[sec][2]&3==3 and not image.overlaps_reloc(at,8) and relocation(image,at) is None
        kind=image.classify(at,8);assert kind in ("writable_file_data","zero_fill_or_cross_file_boundary")
        raw=image.file_bytes(at,8)
        assert raw==bytes(8) or (raw is None and at>=seg[1] and image.sections[sec][1]==8)
        named=[s for s in image.symbols if s["section"]==sec and s["size"] and s["va"]<at+8 and at<s["va"]+s["size"]]
        assert all(s["va"]<=at and at+8<=s["va"]+s["size"] and s["info"]&15==1 for s in named)
        return dict(slot=at,classification=kind,section=image.names[sec],initial="zero_fill" if raw is None else raw.hex(),containing_symbols=named,synthetic_pointer=True)
    desc={};raws={};excluded=[];context=None
    for r in g["members"]:
        v=r["va"];assert eligible(current,prior,v) and current[v]["name"]==r["name"]
        assert {s for s,_ in symbols[v]}=={60} and text[3]<=v<v+60<=text[3]+text[5] and v+60<=mc.NEXT_START.get(v,v+60)
        b=image.file_bytes(v,60);assert digest(b)==r["body_sha256"] and r["aliases"]==sorted(n for _,n in symbols[v])
        assert not r["edges"] and r["indirect_sites"]==[44]
        name=re.fullmatch(r"bgfx::vk::vkDestroy\(bgfx::vk::Vk([A-Za-z0-9]+)&\)",r["name"]);assert name
        suffix=name.group(1);function="vkDestroy"+suffix;expected_symbol="_ZN4bgfx2vk"+str(len(function))+function+"E"
        try:
            ctx=context_pointer(v,b);fn=got(v,b,20,28,9)
            assert fn["symbol"]["name"]==expected_symbol and fn["symbol"]["size"]==8,("typed global extent",fn)
            assert ctx["slot"]!=fn["symbol"]["va"] and abs(ctx["slot"]-fn["symbol"]["va"])>=48
            proof=[q for q in r["candidate_relocated_adrp_ldr_references"] if q["adrp_offset"]==20 and q["load_offset"]==28];assert len(proof)==1
            q=proof[0];assert q["slot"]==fn["slot"] and q["symbol"]==expected_symbol and q["symbol_va"]==fn["symbol"]["va"] and q["symbol_index"]==fn["symbol_index"]
            # Independently prove full decoded dataflow (including context
            # GOT pair missed by the historical heuristic). The historical
            # candidate at +36 is not treated as a relocation load.
            a=asm(b,v)
            assert a[:4]==[("stp","x19, x30, [sp, #-0x10]!"),("mov","x19, x0"),("ldr","x1, [x19]"),("cbz",f"x1, #0x{v+52:x}")]
            assert a[4][0]=="adrp" and a[5][0]=="adrp" and a[6][0]=="ldr" and a[7][0]=="ldr"
            assert a[8:]==[("ldr","x0, [x8, #0x770]"),("ldr","x9, [x9]"),("ldr","x2, [x8, #8]"),("blr","x9"),("str","xzr, [x19]"),("ldp","x19, x30, [sp], #0x10"),("ret","")]
            ws=list(struct.unpack("<15I",b))
            # The ranker masks every ADRP immediate, including the direct
            # context slot, even when no relocation reference is discovered.
            assert [i for i,w in enumerate(ws) if w&0x9f000000==0x90000000]==[4,5]
            for i in (4,5):ws[i]&=0x9f00001f
            for p in r["candidate_relocated_adrp_ldr_references"]:
                ws[p["load_offset"]//4]&=0xffc003ff
            assert digest(struct.pack("<15I",*ws))==GROUP
            if context is None:context=ctx
            assert ctx==context
            ep=0x21000000+v;assert image.segment(ep,4) is None
            desc[v]=dict(va=v,name=r["name"],body_sha256=digest(b),context=ctx,dispatch=fn,endpoint=ep,words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)])
            raws[v]=b
        except (AssertionError,KeyError):
            excluded.append(dict(va=v,name=r["name"],diagnostic=traceback.format_exc()))
    assert len(desc)+len(excluded)==15
    return desc,raws,excluded
def fixture(v,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2
    handle=(0,1,0x10000,0xdeadbeef,0x100000001,0xffffffffffffffff,0,0x8000000000000000)[mode%8]
    device=(0x123456789abcdef0+mode*16)&0xffffffffffffffff
    allocator=0 if mode&1 else 0x1200100+mode*32
    obj=bytearray((i*13+seed*17)&255 for i in range(32));sd.put(obj,0,handle,8)
    ctx=bytearray((i*11+seed*7)&255 for i in range(SIZE));sd.put(ctx,8,allocator,8);sd.put(ctx,0x770,device,8)
    c=d["context"]["slot"];f=d["dispatch"]["symbol"]["va"];ep=d["endpoint"]
    regions={BASE:bytes(obj),CONTEXT:bytes(ctx),bias+c:struct.pack("<Q",CONTEXT),bias+f:struct.pack("<Q",bias+ep)}
    slots={};closure={};rd=sd.span(BASE,8);wr=set()
    if handle:
        slots={d["dispatch"]["slot"]:f};closure={ep:struct.pack("<I",0xd65f03c0)}
        rd|=sd.span(bias+c,8)|sd.span(CONTEXT+8,8)|sd.span(CONTEXT+0x770,8)|sd.span(bias+f,8);wr|=sd.span(BASE,8)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw,seed,[BASE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and fpsr==0 and slot_reads==sorted(a+i for a in slots for i in range(8))
    want=bytearray(obj)
    if handle:sd.put(want,0,0,8)
    assert bytes(u.mem_read(BASE,len(obj)))==want and bytes(u.mem_read(CONTEXT,SIZE))==ctx and bytes(u.mem_read(bias+c,8))==regions[bias+c] and bytes(u.mem_read(bias+f,8))==regions[bias+f]
    expected=[v+o for o in (range(0,48,4) if handle else (0,4,8,12))]
    if handle:expected.append(ep);expected.append(v+48)
    expected.extend((v+52,v+56));assert trace==expected
    events=[]
    if handle:
        events=[u.reg_read(getattr(mc.ac,f"UC_ARM64_REG_X{i}")) for i in range(3)]
        assert events==[device,handle,allocator] and u.reg_read(mc.ac.UC_ARM64_REG_X9)==bias+ep
    vals=[v,seed,device,allocator,*obj];out=[*want,int(bool(handle)),*events]
    return vals+out,dict(seed=seed,bias=bias,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,events=events)
def generate(a):
    current,rank,prior,_,_=load(a)
    ds,raws,excluded=derive(a.elf.read_bytes(),current,rank,prior)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"vulkan_destroy_handles_fixtures.txt").open("w") as f:
        f.write("gt403-vulkan-destroy-handles-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(v,d,s,raws[v]) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,native_cases=CASES,case_evidence=[e for _,e in batch]))
            for vals,_ in batch:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,rejected=rejected,structural_rejections=excluded,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"vulkan_destroy_handles_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    assert len(models)==15 and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
