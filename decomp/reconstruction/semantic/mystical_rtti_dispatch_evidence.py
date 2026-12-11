#!/usr/bin/env python3
"""Inspect exact ABI RTTI dispatch slots independent of sparse table prefixes. No coverage."""
import argparse,csv,hashlib,json,pathlib,struct,subprocess,sys
from dataclasses import asdict
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import direct_forwarding as df
sys.path.insert(0,str(ROOT/"virtual"))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elf_image import Image
from type_layout import unique_defined,typeinfo_records,exact_pointer,relocation,raw,function_slot
lift=df.lift
CATALOG=16537976223
INSPECTION=16538236683
ROOTS={0x117d6bc,0x1776dd0}


def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23630
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    previous=json.loads((a.previous/"list-rtti-evidence.json").read_text())
    assert previous["elf_sha256"]==lift.SHA and len(previous["roots"])==16
    old={r["va"]:r for r in previous["roots"]+previous["first_level_local_dependencies"]}
    for va in ROOTS&old.keys():
        r=old[va];assert hashlib.sha256(image.file_bytes(va,r["size"])).hexdigest()==r["body_sha256"]
    targets=set(ROOTS)
    types=unique_defined(image,"_ZTI");vtables=unique_defined(image,"_ZTV")
    ti={r["symbol"]:r for r in typeinfo_records(image)[0]}
    got=[]
    for va in (0x1dfd168,0x1dfeb20,0x1dfd888,0x1dfbca8,0x1dfad80):
        r=relocation(image,va);assert r is not None
        s=image.symbols[r.symbol]
        choices=types if va in (0x1dfd168,0x1dfeb20) else vtables
        ptr=exact_pointer(image,va,choices) if va!=0x1dfad80 else None
        if va!=0x1dfad80:assert ptr is not None
        got.append(dict(va=va,relocation=asdict(r),symbol=s,pointer=ptr))
    selected={row["pointer"]["symbol"] for row in got[:2]}
    assert all(n in ti for n in selected)
    rtti=[ti[n] for n in sorted(selected)]
    table_names={row["pointer"]["symbol"] for row in got[2:4]}|{t["vptr"]["symbol"] for t in rtti}
    tables=[]
    for name in sorted(table_names):
        v=vtables[name];va=v["va"];size=v["size"]
        assert raw(image,va,8)==bytes(8)
        typ="_ZTI"+name[4:];r=exact_pointer(image,va+8,{typ:types.get(typ)})
        assert r is not None
        slots=[]
        # ABI typeinfo vtables have null/unresolved entries in the prefix.
        # Do not infer the table ends there. Probe the exact dynamic_cast
        # ABI offsets independently, with the named vtable extent check.
        offsets=(0x38,0x40) if name.startswith("_ZTVN10__cxxabiv1") else tuple(range(0,size-16,8))
        for off in offsets:
            slot=va+16+off
            assert slot+8<=va+size
            rec=function_slot(image,slot,set(symbols));assert rec is not None
            assert rec["target_va"] in symbols
            t=rec["target_va"];slots.append(dict(offset=off,**rec))
            if name.startswith("_ZTVN10__cxxabiv1"):
                assert 4<=max(n for n,_ in symbols[t])<=4096
                targets.add(t)
        tables.append(dict(symbol=name,va=va,size=size,header_rtti=r,slots=slots))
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
    deps=[extract(va,native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0]) for va in sorted(extra-targets) if max(n for n,_ in symbols[va])<=4096]
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        roots=rows,first_level_local_dependencies=deps,got=got,rtti=rtti,vtables=tables,coverage_credit=0)
    (a.out/"mystical-rtti-dispatch-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(targets=len(rows),local_dependencies=len(deps),coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
