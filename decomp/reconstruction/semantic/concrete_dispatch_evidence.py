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
CATALOG=16515872869
INSPECTION=16514260651
ROOTS={0x1117240,0x1118d14,0x1499e98,0x14a6fac,0x14a4bcc,0xa296a8,0xa29438,0xa29848,0xa29a04,0xa29a8c,0xa296e0,0xa38bec,0xaf8e7c}
OWNERS={"TMNTDonnie::PigPunch","TMNTRaphael::BadgerPunch","TMNTSplinter::RabbitPunch","TMNTLeo::DogPunch","TMNTMikey::MousePunch","ubiservices::EventInfoGameSuspendedStart","HorizontalScrollBarComponent","ScrollBarRenderComponent"}
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23498
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"child-dispatch-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==32
    old={r["va"]:r for r in previous["roots"]}
    for va in ROOTS&old.keys():
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
    tables,_=virt.primary_tables(image,set(symbols))
    bindings=[];targets=set(ROOTS)
    # Independent small-extension cohort: exact defined unmodeled starts
    # with no direct/indirect control-transfer blocker in the pinned inventory.
    with (a.catalog/"automation-inventory.tsv").open() as f:
        extension={int(r["elf_va"],16) for r in csv.DictReader(f,delimiter="\t")
            if r["route"]=="small_instruction_extension_candidate" and r["defined_symbol"]=="1"
            and not (set(json.loads(r["unsupported_families"]))&{"direct_call","indirect_call","indirect_jump"})}
    assert len(extension)==35
    targets.update(extension)
    for owner in sorted(OWNERS):
        if owner not in tables:continue
        t=tables[owner];rows=[]
        for offset,slot in sorted(t["slots"].items()):
            target=slot["target_va"]
            assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==target
            rows.append(slot)
            if offset in (16,24,32,56) and target in symbols and len({s for s,_ in symbols[target]})==1 and 4<=max(s for s,_ in symbols[target])<=4096:targets.add(target)
        bindings.append(dict(owner=owner,address_point=t["address_point"],vtable_symbol=t["vtable_symbol"],slots=rows))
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
    (a.out/"concrete-dispatch-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(targets=len(rows),local_dependencies=len(deps),tables=len(bindings),missing_owners=report["missing_owners"],coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
