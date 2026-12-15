#!/usr/bin/env python3
"""Inspection only: exact primary virtual slots for avatar render-data updates."""
import argparse,json,pathlib,struct
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUP="2d2b9b756a9b619edcd05c229071811ae0d5e0dbb687b1cc6da118a19d19a934"
BASE=0xfcfaf8
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    current,defined,base,rank=baseline.read(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    roots=[BASE]+[r["va"] for r in proof.groups[GROUP]["members"]];assert len(roots)==13
    extras=[v for v,r in current.items() if r['name'].endswith('::GetCharacterOffsetSpecified(AvatarRenderData*) const') and v!=0xfd04f4]
    roots+=extras
    out=[]
    for v in roots:
        owner=current[v]["name"].rsplit("::",1)[0];t=proof.tables.get(owner)
        if not t:
            out.append(dict(root=v,owner=owner,reason="no_primary_table"));continue
        point=t["address_point"];rt="_ZTI"+t["vtable_symbol"][4:]
        path=proof.path(rt,"_ZTI18AvatarRenderObject")
        slots=[]
        for off in (0x108,0x140,0x178,0x180):
            s=point+off;rel=rb.relocation(image,s)
            target,kind=image.defined_function(rel,set(symbols))
            row=dict(offset=off,slot=s,target=target,relocation_kind=kind)
            if target:
                size,={x for x,_ in symbols[target]};b=image.file_bytes(target,size)
                row.update(name=current[target]["name"],size=size,body_sha256=digest(b),aliases=sorted(a for _,a in symbols[target]),semantic=current[target]["semantic_model"],machine=current[target]["machine_lift"])
                if size<=256:row["asm"]=[[x.mnemonic,x.op_str] for x in dis.disasm(b,target)]
            slots.append(row)
        out.append(dict(root=v,owner=owner,table=t["vtable_symbol"],table_va=t["vtable_va"],point=point,zero_offset=image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8),path=path,slots=slots,root_slots=[s for s in t["slots"].values() if s["target_va"]==v]))
    a.out.mkdir();(a.out/"avatar-update-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,roots=out),separators=(",",":"))+"\n")
    print(f"{len(out)} primary table candidates inspected; zero coverage credit")
if __name__=="__main__":main()
