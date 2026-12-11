#!/usr/bin/env python3
"""Exact bounded indirect-call evidence and candidate provenance inventory.

No inferred dynamic type, external callback target, or coverage credit.
Relocation-backed primary slots are possible bindings, not a complete
runtime target set. Preserve rejected/non-closed cases for later work.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys,collections
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"virtual"),str(ROOT/"elf_data")]
import lift_virtual as virt
import virtual_batch as vb
import fde_batch as fde
import extra_fp,extra_integer_simd
import lift_indirect as indirect
from elf_image import Image
from type_layout import typeinfo_records
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
lift=virt.lift
CATALOG=16505345628
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);assert not image.textrel
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23448
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with (a.catalog/"automation-inventory.tsv").open() as f:
        selected={int(r["elf_va"],16) for r in csv.DictReader(f,delimiter="\t")
            if r["route"]=="small_instruction_extension_candidate" and json.loads(r["unsupported_families"])=={"indirect_call":1}}
    assert len(selected)==205
    text,symbols=lift.read_elf(data);starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    tables,table_report=virt.primary_tables(image,set(symbols))
    typeinfo,type_report=typeinfo_records(image)
    relocation_slots=indirect.slots_for(image,set(symbols))
    decode=vb.cfg_decoder()
    vb.self_test(decode)
    a.out.mkdir()
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    def body(va):
        sizes={n for n,_ in symbols[va]};assert len(sizes)==1
        size=next(iter(sizes));assert 4<=size<=4096 and va%4==size%4==0
        assert text[3]<=va<va+size<=text[3]+text[5] and va+size<=next_start.get(va,va+size)
        raw=image.file_bytes(va,size)
        ins=list(dis.disasm(raw,va));assert sum(i.size for i in ins)==size
        words=list(struct.unpack("<"+"I"*(size//4),raw))
        (a.out/f"{va:08x}.asm").write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
        return dict(va=va,size=size,name=native.get(va,{}).get("name") or sorted(n for _,n in symbols[va])[0],
            words=[f"{w:08x}" for w in words],body_sha256=hashlib.sha256(raw).hexdigest()),words
    # Explicit typed-argument families selected by exact demangled symbols.
    # Other names are preserved without assigning an invented receiver.
    arg_types={"File_Default","ubiservices::EventInfoBase","json11::JsonValue"}
    interest=set(arg_types)
    for owner in tables:
        if owner.startswith("json11::"):interest.add(owner)
    records=[];counts=collections.Counter();targets=set()
    for va in sorted(selected):
        r,words=body(va);n=native[va]
        assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
        sites=[va+4*i for i,w in enumerate(words) if w&0xfffffc1f==0xd63f0000]
        assert len(sites)==1
        table=virt.owner_for(r["name"],tables)
        old_reason="no_exact_primary_owner"
        if table:
            interest.add(table["owner"])
            _,why=decode(va,words,table,available)
            old_reason=why or "previous_primary_decoder_admits"
        _,rel_reason=indirect.decode_root(va,words,relocation_slots,available,allow_unclosed=True,symbol_starts=set(symbols))
        counts[old_reason]+=1
        r.update(indirect_site=sites[0],primary_owner=table["owner"] if table else None,
                 prior_primary_result=old_reason,relocation_decode_result=rel_reason or "structurally_admitted")
        records.append(r)
    # Keep actual slot identities and closure availability for candidate
    # types. No arbitrary synthetic pointer target is proposed.
    choices=[]
    for owner in sorted(interest&tables.keys()):
        t=tables[owner]
        slots=[]
        for offset,s in sorted(t["slots"].items()):
            target=s["target_va"]
            slots.append(dict(**s,closed=target in available,
                name=native.get(target,{}).get("name") or sorted(n for _,n in symbols[target])[0]))
            if owner in arg_types or owner.startswith("json11::"):
                if target in available and max(n for n,_ in symbols[target])<=256:targets.add(target)
        choices.append(dict(**{k:v for k,v in t.items() if k!="slots"},slots=slots))
    dependencies=[]
    for va in sorted(targets-selected):
        try:r,_=body(va)
        except AssertionError:continue
        dependencies.append(r)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,roots=records,
        primary_tables=choices,typeinfo=typeinfo,table_report=table_report,typeinfo_report=type_report,
        prior_primary_counts=dict(counts),closed_typed_target_bodies=dependencies,coverage_credit=0)
    (a.out/"indirect-call-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(roots=len(records),primary_tables=len(choices),prior_primary_counts=dict(counts),
        closed_typed_targets=len(dependencies),coverage_credit=0),indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
