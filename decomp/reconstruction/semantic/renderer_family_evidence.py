#!/usr/bin/env python3
"""Bounded exact evidence for initialized shared renderer update callers.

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
PREVIOUS=16503394657
BASE_PLT=0x997aa0
BASE=0xff092c
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23498
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"clock-followup-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA
    old={r["va"]:r for r in previous["roots"]+previous["first_level_local_dependencies"]}
    with (a.catalog/"direct-edges.tsv").open() as f:
        callers={int(r["caller"],16)-0x100000 for r in csv.DictReader(f,delimiter="\t") if int(r["target"],16)==BASE_PLT+0x100000}
    eligible={v for v in callers if v in native and native[v]["defined_symbol"]=="1" and not native[v]["machine_lift"] and not native[v]["semantic_model"] and 0<int(native[v]["symbol_extent_bytes"] or 0)<=256}
    assert len(eligible)==78 and stubs[BASE_PLT]["kind"]=="defined_plt" and stubs[BASE_PLT]["target_va"]==BASE
    targets=eligible-old.keys()
    assert eligible-targets=={0x1091698}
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
    for r in rows:assert any(e["target"]==BASE_PLT and e["binding"]==stubs[BASE_PLT] for e in r["edges"])
    dependencies=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(extra-targets-old.keys()-{BASE}) if max(n for n,_ in symbols[va])<=1024]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,previous_inspection_artifact=PREVIOUS,
        base_binding=stubs[BASE_PLT],roots=rows,first_level_local_dependencies=dependencies,
        previously_inspected=sorted(eligible-targets),coverage_credit=0)
    (a.out/"renderer-family-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(roots=len(rows),local_dependencies=len(dependencies),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
