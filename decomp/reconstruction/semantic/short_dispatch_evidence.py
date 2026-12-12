#!/usr/bin/env python3
"""Bounded short indirect call/tail inspection. No root credit.
Reuse the exact seven LoadFromFile wrappers from prior evidence, inspect
their concrete File_Default target, and the remaining short renderer tails.
Vtable and constructor records are evidence candidates, never assumed
object bindings or proof of dynamic subclass dispatch."""
import argparse,csv,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data"),str(ROOT/"virtual")]
import direct_forwarding as df
import lift_virtual as virt
from type_layout import relocation,typeinfo_records
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from elf_image import Image
lift=df.lift
CATALOG=16598779232
PREVIOUS=16507581458
LOADS=set(range(0xa63d48,0xa63e69,0x30))
END={0x10433c4,0x104a7f8,0x1056928,0x10737b0,0x110c610,0x110e524,0x1113b94}
UPDATE={0xfefed0,0x10425a8,0x10f8ed4,0x1100c40}
ROOTS=LOADS|END|UPDATE
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23834
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    old=json.loads((a.previous/"indirect-call-evidence.json").read_text())
    assert old["elf_sha256"]==lift.SHA
    old_rows={r["va"]:r for r in old["roots"]}
    assert LOADS<=old_rows.keys()
    tables,stats=virt.primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    a.out.mkdir();records={}
    def extract(va,limit=4096):
        if va in records:return records[va]
        sizes={n for n,_ in symbols.get(va,[])}
        if len(sizes)!=1:return None
        size,=sizes
        if not(4<=size<=limit and size%4==va%4==0 and va+size<=next_start.get(va,va+size) and text[3]<=va<va+size<=text[3]+text[5]):return None
        raw=image.file_bytes(va,size);words=[w for w, in struct.iter_unpack("<I",raw)]
        edges=[];indirect=[]
        for i,w in enumerate(words):
            pc=va+4*i
            if w&0x7c000000==0x14000000:
                target=pc+4*lift.sign_value(w&0x3ffffff,26)
                if va<=target<va+size:continue
                edges.append(dict(site=pc,target=target,kind="call" if w&0x80000000 else "tail",binding=stubs.get(target),
                    aliases=sorted(n for _,n in symbols.get(target,[]))))
            if w&0xfffffc1f in (0xd61f0000,0xd63f0000):
                indirect.append(dict(site=pc,reg=(w>>5)&31,kind="call" if w&0x00200000 else "tail"))
        ins=list(dis.disasm(raw,va));assert sum(i.size for i in ins)==size
        (a.out/f"{va:08x}.asm").write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
        r=dict(va=va,name=native.get(va,{}).get("name",""),size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],
            edges=edges,indirect=indirect,aliases=sorted(n for _,n in symbols[va]))
        records[va]=r;return r
    assert len(ROOTS)==18
    for va in ROOTS:
        n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
        r=extract(va,64);assert r is not None and len(r["indirect"])==1
        if va in LOADS:assert r["words"]==old_rows[va]["words"] and r["body_sha256"]==old_rows[va]["body_sha256"]
    owners={"File_Default"}|{native[v]["name"].split("::")[0] for v in END|UPDATE}
    bindings=[];targets=set()
    for owner in sorted(owners):
        t=tables.get(owner)
        if t is None:
            bindings.append(dict(owner=owner,missing_primary=True));continue
        # Slot offsets observed as 64-bit LDR immediate operands are candidates,
        # not a register-flow proof. Record exact slot relocations and bodies.
        relevant={40} if owner=="File_Default" else set()
        for va in END|UPDATE:
            if native[va]["name"].startswith(owner+"::"):
                for word in records[va]["words"]:
                    w=int(word,16)
                    if w&0xffc00000==0xf9400000:relevant.add(8*((w>>10)&4095))
        slots=[]
        for off in sorted(relevant&t["slots"].keys()):
            slot=t["slots"][off];assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==slot["target_va"]
            slots.append(slot);targets.add(slot["target_va"])
        chain=[];name="_ZTI"+t["vtable_symbol"][4:]
        while name in types and len(chain)<8:
            rec=types[name];chain.append(rec)
            if rec["kind"]!="single":break
            name=rec["bases"][0]["typeinfo"]["symbol"]
        bindings.append(dict(owner=owner,vtable_symbol=t["vtable_symbol"],address_point=t["address_point"],rtti_chain=chain,observed_offset_slots=slots))
        if owner=="File_Default":assert t["slots"][40]["target_va"]==0xabba58
    for va in sorted(targets-ROOTS):extract(va,512)
    # Bounded exact named constructors and first-level direct dependencies
    # for these owners. Constructor bodies are evidence only.
    ctors={v for v,r in native.items() if any(r["name"].startswith(owner+"::"+owner+"(") for owner in owners) and r["defined_symbol"]=="1"}
    for va in sorted(ctors):extract(va,4096)
    first={e["binding"]["target_va"] if e["binding"] and e["binding"]["kind"]=="defined_plt" else e["target"] for r in list(records.values()) for e in r["edges"]}
    for va in sorted(first-set(records)):extract(va,512)
    result=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,previous_artifact=PREVIOUS,coverage_credit=0,
        roots=[records[v] for v in sorted(ROOTS)],file_read_target=records[0xabba58],owner_bindings=bindings,
        constructor_starts=sorted(ctors),other_bounded_bodies=[records[v] for v in sorted(set(records)-ROOTS-{0xabba58})],table_report=stats)
    (a.out/"short-dispatch-evidence.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(dict(roots=len(ROOTS),bounded_bodies=len(records),owners=len(bindings),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
