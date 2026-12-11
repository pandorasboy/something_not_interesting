#!/usr/bin/env python3
"""Bounded original symbol evidence for short named clock-dependent game functions.

No interpretation or coverage credit. Preserve exact original instruction
words and disassembly for specifically selected unmodeled game methods.
Record direct branch targets and exact resolved local PLT identities only.
"""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
sys.path.insert(0,str(ROOT/"virtual"))
import lift_virtual as virt
from type_layout import relocation
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16511039399
INSPECTION=16507581458
ROOTS={0xf13ef8:("json11::JsonArray",72,0xf14298),0xf13f18:("json11::JsonObject",88,0xf141fc)}
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23474
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"indirect-call-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==205
    old={r["va"]:r for r in previous["roots"]+previous["closed_typed_target_bodies"]}
    tables,_=virt.primary_tables(image,set(symbols))
    targets=set();bindings=[]
    for va,(owner,offset,target) in ROOTS.items():
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
        assert not native[va]["machine_lift"] and not native[va]["semantic_model"]
        t=tables[owner];slot=t["slots"][offset]
        assert slot["target_va"]==target and image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==target
        bindings.append(dict(wrapper=va,owner=owner,address_point=t["address_point"],slot=slot))
        targets.add(target)
    # Also preserve the base default operator targets at the same slot.
    for offset,target in ((72,0xf1410c),(88,0xf14184)):
        t=tables["json11::JsonValue"];slot=t["slots"][offset]
        assert slot["target_va"]==target and image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==target
        targets.add(target)
    assert not targets&old.keys()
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
    rows=[extract(va,native[va]["name"]) for va in sorted(targets)]
    deps=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(extra-targets-old.keys())]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        bindings=bindings,roots=rows,first_level_local_dependencies=deps,coverage_credit=0)
    (a.out/"json-index-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(targets=len(rows),local_dependencies=len(deps),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
