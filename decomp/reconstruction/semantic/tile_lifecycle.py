#!/usr/bin/env python3
"""Tile field cleanup and existing-extra planting with exact ELF salt binding.
No destruction, ownership transfer, world mutation, allocation or new object.
The salt is either original immutable bytes or an explicit initialized scalar.
"""
import argparse,csv,hashlib,json,pathlib,struct,re,traceback
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16529411726
INSPECTION=CATALOG
ROOTS={0xb6cdd8:("Clear",0),0xb70a90:("PlantTreeInitialized",1)}
GOT=0x1e004a8
EXTRA=0x700100
ITEM=0x800100
SET_FRUIT=0xb80490
span,put,get=gs.span,gs.put,gs.get

def tile_binding(image):
    rels=image.reloc_by_offset[GOT];assert len(rels)==1
    r=rels[0];sym=None
    if r.kind==1027 and not r.symbol:va=r.addend
    else:
        assert r.kind in (257,1025) and r.symbol and r.addend==0
        sym=image.symbols[r.symbol]
        assert sym["section"] not in (0,0xfff1,0xfff2) and sym["info"]&15==1 and sym["size"]>=2
        va=sym["va"]
    seg=image.segment(va,2);sec=image.section(va,2)
    assert seg is not None and sec is not None and va%2==0 and va!=GOT
    assert not image.overlaps_reloc(va,2) and seg not in image.unknown_relocation_segments
    immutable=image.immutable(va,2)
    if immutable is None:
        assert seg[4]&2 and not seg[4]&1 and image.sections[sec][2]&3==3
        assert sym is not None or any(s["va"]==va and s["info"]&15==1 and s["size"]>=2 and s["section"] not in (0,0xfff1,0xfff2) for s in image.symbols)
    n,=set(s for s,_ in mc.IMAGE_SYMBOLS[1][SET_FRUIT]);assert n==8
    body=image.file_bytes(SET_FRUIT,n);word,ret=struct.unpack("<II",body)
    assert word&0xffc003ff==0x39000001 and ret==0xd65f03c0
    off=(word>>10)&0xfff;assert off<256
    stub=mc.STUBS[0x929c00];assert stub["kind"]=="defined_plt" and stub["target_va"]==SET_FRUIT and stub["symbol"]=="_ZN9TileExtra20SetFruitCountToSpawnEh"
    return dict(got_va=GOT,target_va=va,relocation=gs.asdict(r),symbol=sym,
        classification="immutable_tile_salt" if immutable is not None else "synthetic_initialized_tile_salt",
        original_bytes=immutable.hex() if immutable is not None else None,fruit_offset=off,
        setter_sha256=hashlib.sha256(body).hexdigest(),setter_words=[f"{word:08x}",f"{ret:08x}"],setter_binding=stub)

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    meta=tile_binding(image);va=meta["target_va"];off=meta["fruit_offset"]
    orig=meta["original_bytes"]
    salt=int.from_bytes(bytes.fromhex(orig),"little") if orig is not None else [0,1,0xffff,0x7fff,0x8000,17,0xfff8,seed*193][seed%8]
    fruit=[0,1,127,128,255,7,42,253][seed%8];mark=seed//4%2
    a=bytearray((i*13+seed*17)&255 for i in range(160));b=bytearray((i*7+seed*11)&255 for i in range(256))
    put(a,4,[0,1,0xffff,0x7fff][seed%4],2)
    put(a,8,[0,8,0xffff,0xfff7,0x8000,0x7fff,1,0x1234][seed//2%8],2)
    put(a,0x28,EXTRA if kind else 0,8)
    put(a,0x90,0,8)
    regions={gs.OBJ:bytes(a),EXTRA:bytes(b)};expected={at:bytearray(blob) for at,blob in regions.items()}
    read=set();write=set();imm={}
    def rd(at,o,n):read.update(span(at+o,n))
    def wr(at,o,v,n):put(expected[at],o,v,n);write.update(span(at+o,n))
    def get_salt():
        regions[bias+GOT]=(bias+va).to_bytes(8,"little");expected[bias+GOT]=bytearray(regions[bias+GOT]);rd(bias+GOT,0,8)
        if orig is None:
            regions[bias+va]=salt.to_bytes(2,"little");expected[bias+va]=bytearray(regions[bias+va]);rd(bias+va,0,2)
        else:imm.update({va+i:v for i,v in enumerate(bytes.fromhex(orig))})
    if kind==0:
        rd(gs.OBJ,0x28,8);rd(gs.OBJ,0x90,8);get_salt()
        for o,v,n in ((0x90,0,8),(4,0,2),(6,0,4),(0x6c,0,2),(0x28,0,8),(0x30,0,1),(0x48,0,1),(0x3c,0,2),
          (0x40,0xffffffff,8),(0x34,0,4),(0x12,0,1),(0,0xffffffff,4),(0x84,0,8),(0x4c,0,8),(0x5c,0,1),(0x64,0,1),(0x60,0,4),(0x5a,salt,2)):
            wr(gs.OBJ,o,v,n)
        args=[gs.OBJ]
    else:
        if mark:
            rd(gs.OBJ,4,2);rd(gs.OBJ,8,2);get_salt()
            flags=get(a,8,2)|8;wr(gs.OBJ,8,flags,2);wr(gs.OBJ,0x5a,(salt+flags+get(a,4,2))&0xffff,2)
        rd(gs.OBJ,0x28,8);wr(EXTRA,off,fruit,1);args=[gs.OBJ,ITEM,0,fruit,mark]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items()) and not tls and fpsr==0
    result=list(u.mem_read(gs.OBJ,len(a)))+list(u.mem_read(EXTRA,len(b)))
    vals=[root,seed,kind,salt,fruit,mark,off,*a,*b]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,
        metadata=meta,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);meta=tile_binding(image)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23614
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"tile-lifecycle-fixtures.txt").open("w") as f:
        f.write("gt403-tile-lifecycle-v1\n")
        for root,(name,kind) in ROOTS.items():
            n=native[root];size=int(n["symbol_extent_bytes"]);assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START[root] and text[3]<=root<root+size<=text[3]+text[5]
            asm=(a.catalog/"evidence"/n["ghidra_address"]/"original.asm").read_text()
            records=[(int(at,16),word) for at,word in re.findall(r"^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s",asm,re.M)]
            assert [at for at,_ in records]==list(range(root,root+size,4))
            raw=image.file_bytes(root,size);words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
            assert words==[w for _,w in records]
            row=dict(va=root,name=n["name"],size=size,words=words,body_sha256=hashlib.sha256(raw).hexdigest())
            try:cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**row,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**row,model="TileLifecycleModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,global_binding=binding,tile_binding=meta,
        models=accepted,rejected=rejected,native_cases=len(accepted)*CASES,
        domain="empty owned pointers for Clear; existing extra and null world for PlantTree; exact scalar salt and initialized synthetic storage")
    (a.out/"tile-lifecycle-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
