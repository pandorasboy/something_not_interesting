#!/usr/bin/env python3
"""Inspect bounded ParticleV2 state and exact emission entry/dependencies. No coverage."""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
from dataclasses import asdict
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
sys.path.insert(0,str(ROOT/"virtual"))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
from type_layout import unique_defined,exact_pointer,relocation,raw as original_data
lift=df.lift
CATALOG=16553395138
INSPECTION=16549136148
ROOTS={0xfbaf70,0xfbb06c,0xfbb420,0xfbb444,0xfbc5b0,0xfbc964,0xbad9d4,0xbae1dc,0xbae2bc,0xbae33c,0xbae3ec,0xbae4ac,0xbae538,0xbae660,0xbae778,0xfb7408,0xeb2248,0xe04074}


def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23671
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"particle-destruction-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==10
    old={r["va"]:r for r in previous["roots"]+previous["first_level_local_dependencies"]}
    for va in ROOTS&old.keys():
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
    targets=set(ROOTS)
    a.out.mkdir();extra=set()
    vtables=unique_defined(image,"_ZTV")
    got=exact_pointer(image,0x1dffd58,vtables)
    assert got is not None and "ParticleV2" in got["symbol"]
    v=vtables[got["symbol"]];assert original_data(image,v["va"],8)==bytes(8)
    types=unique_defined(image,"_ZTI");ti="_ZTI"+got["symbol"][4:]
    header=exact_pointer(image,v["va"]+8,{ti:types[ti]});assert header is not None
    def extract(va,name):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=next(iter(sizes));assert 4<=size<=16384 and size%4==va%4==0 and va+size<=next_start.get(va,va+size)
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
                if local in symbols and len({s for s,_ in symbols[local]})==1 and max(s for s,_ in symbols[local])<=16384:
                    extra.add(local)
        # Limit disassembly to this exact symbol extent, never the full image.
        dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
        ins=list(dis.disasm(raw,va))
        assert sum(i.size for i in ins)==size
        asm="\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n"
        (a.out/f"{va:08x}.asm").write_text(asm)
        return dict(va=va,name=name,size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w in words],edges=edges)
    # EmitParticle is unusually large: retain exact whole-body digest and
    # bounded entry disassembly, not a bulk raw export of 614364 bytes.
    ev=0xf1f898;size,=set(n for n,_ in symbols[ev]);assert size==614364 and ev+size<=next_start[ev]
    blob=image.file_bytes(ev,size);assert blob is not None
    entry=blob[:1024];dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    ins=list(dis.disasm(entry,ev));assert sum(i.size for i in ins)==len(entry)
    (a.out/"emit-entry.asm").write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
    emission=dict(va=ev,size=size,body_sha256=hashlib.sha256(blob).hexdigest(),entry_size=len(entry),entry_sha256=hashlib.sha256(entry).hexdigest())
    rows=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(targets)]
    deps=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(extra-targets) if max(n for n,_ in symbols[va])<=4096]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        roots=rows,first_level_local_dependencies=deps,particle_vtable=got,particle_vtable_header=header,emission=emission,coverage_credit=0)
    (a.out/"particle-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(targets=len(rows),local_dependencies=len(deps),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
