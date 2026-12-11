#!/usr/bin/env python3
"""Inspect six exact concrete renderer primary slots and constructors. No inspection coverage."""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
from dataclasses import asdict
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
sys.path.insert(0,str(ROOT/"virtual"))
import lift_virtual as virt
from type_layout import relocation,typeinfo_records,unique_defined,exact_pointer
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16524919937
INSPECTION=16518245139
SPECS={
 "HatRenderObject2":(0x10df3bc,0x10df1d4,0x148,0x10df42c),
 "TSEDRenderObject":(0x1106d5c,0x1106a20,0x2f0,0x1106d8c),
 "SakurasRevengeRenderObject":(0x1161678,0x11615fc,0x2d0,0x116169c),
 "RidingGorillaRenderObject":(0x1106858,0x11067c0,0x2f0,0x1106880),
 "PeacockWingsRenderObject":(0x110f67c,0x110f1dc,0x2f0,0x110f6b4),
 "YingYangPendantRenderObject":(0x113bed4,0x113bdf0,0x2f0,0x113bf00),
}
ROOTS={v for row in SPECS.values() for v in row[:2]}
OWNERS=set(SPECS)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23579
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"renderer-family-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==77
    old={r["va"]:r for r in previous["roots"]+previous["first_level_local_dependencies"]}
    for va in ROOTS&old.keys():
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
    tables,_=virt.primary_tables(image,set(symbols))
    bindings=[];targets=set(ROOTS);extension=set()
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    vt=unique_defined(image,"_ZTV")
    for owner,(root,ctor,offset,site) in sorted(SPECS.items()):
        t=tables[owner];slot=t["slots"][offset];target=slot["target_va"]
        rel=relocation(image,slot["slot_va"]);assert rel and image.defined_function(rel,set(symbols))[0]==target
        symbol=t["vtable_symbol"];assert vt[symbol]["va"]+16==t["address_point"]
        root_word,=struct.unpack("<I",image.file_bytes(site,4))
        assert root_word&0xfffffc1f in (0xd61f0000,0xd63f0000)
        assert any(s["target_va"]==root for s in t["slots"].values()) or owner=="PeacockWingsRenderObject"
        ctor_size,=set(n for n,_ in symbols[ctor])
        ctor_raw=image.file_bytes(ctor,ctor_size);assert ctor_raw is not None
        # Enumerate exactly relocated ADRP/LDR references to this vtable in
        # the concrete constructor; the store chain is audited separately.
        ws=[w for w, in struct.iter_unpack("<I",ctor_raw)];refs=[]
        for i,w in enumerate(ws[:-1]):
            l=ws[i+1];reg=w&31
            if w&0x9f000000!=0x90000000 or l&0xffc00000!=0xf9400000 or (l>>5)&31!=reg:continue
            imm=lift.sign_value(((w>>5)&0x7ffff)<<2|((w>>29)&3),21)
            at=ctor+4*i;got=(at&~4095)+(imm<<12)+8*((l>>10)&0xfff)
            pointer=exact_pointer(image,got,{symbol:vt[symbol]})
            if pointer is not None:
                refs.append(dict(site=at,got_va=got,pointer=pointer,load_register=l&31,words=[f"{x:08x}" for x in ws[i:i+8]]))
        chain=[];name="_ZTI"+symbol[4:];seen=set()
        while name in types and name not in seen:
            seen.add(name);rec=types[name];chain.append(rec)
            if rec["kind"]!="single" or len(rec["bases"])!=1:break
            name=rec["bases"][0]["typeinfo"]["symbol"]
        if target in symbols and len({s for s,_ in symbols[target]})==1 and 4<=max(s for s,_ in symbols[target])<=4096:targets.add(target)
        bindings.append(dict(owner=owner,root=root,constructor=ctor,dispatch_site=site,dispatch_word=f"{root_word:08x}",
            address_point=t["address_point"],vtable_symbol=symbol,slot=slot,slot_relocation=asdict(rel),rtti_chain=chain,
            constructor_vtable_references=refs,constructor_store_proven=False))
    assert len(bindings)==len(OWNERS)
    a.out.mkdir();extra=set()
    def extract(va,name):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=next(iter(sizes));assert 4<=size<=4096 and size%4==va%4==0 and va+size<=next_start.get(va,va+size)
        off=text[4]+va-text[3];raw=data[off:off+size]
        assert text[3]<=va<va+size<=text[3]+text[5]
        words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[]
        for i,w in enumerate(words):
            if w&0x7c000000==0x14000000:
                at=va+4*i;target=at+4*lift.sign_value(w&0x3ffffff,26)
                if va<=target<va+size:continue
                rec=stubs.get(target)
                edges.append(dict(site=at,kind="call" if w&0x80000000 else "tail",target=target,binding=rec,
                    aliases=sorted({n for _,n in symbols.get(target,[])})))
                local=rec["target_va"] if rec and rec["kind"]=="defined_plt" else target
                if local in symbols and len({s for s,_ in symbols[local]})==1 and max(s for s,_ in symbols[local])<=4096:
                    extra.add(local)
        # Limit disassembly to this exact symbol extent, never the full image.
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
        ins=list(dis.disasm(raw,va))
        assert sum(i.size for i in ins)==size
        asm="\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n"
        (a.out/f"{va:08x}.asm").write_text(asm)
        return dict(va=va,name=name,size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges)
    rows=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(targets)]
    deps=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(extra-targets) if max(n for n,_ in symbols[va])<=512]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        bindings=bindings,extension_roots=sorted(extension),missing_owners=sorted(OWNERS-{b["owner"] for b in bindings}),roots=rows,first_level_local_dependencies=deps,coverage_credit=0)
    (a.out/"renderer-virtual-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(targets=len(rows),local_dependencies=len(deps),tables=len(bindings),missing_owners=report["missing_owners"],coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
