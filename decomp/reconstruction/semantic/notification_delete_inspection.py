#!/usr/bin/env python3
"""Inspection only: exact NotificationCustom and virtual deleteObject dependencies."""
import argparse,json,pathlib,struct
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUP="d53ddc220dbf0fa019d5f52381d486209f747f738877c4bf42b0faa083eaf374"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    current,defined,base,rank=baseline.read(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    roots=[0x16aa714,0x1689cc0,0x1659340,0x1676d1c,0x162dc70]+[r["va"] for r in groups[GROUP]["members"]]
    todo=[(v,0) for v in roots];rows={}
    while todo:
        v,depth=todo.pop(0)
        if v in rows:continue
        n,={x for x,_ in symbols[v]};assert v in defined and n==int(current[v]["symbol_extent_bytes"]) and 4<=n<=1024 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n);ins=list(dis.disasm(raw,v));assert len(ins)*4==n
        es=[]
        for x in ins:
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:continue
            rec=mc.STUBS.get(t)
            es.append(dict(offset=x.address-v,target=t,binding=rec))
            if rec and rec["kind"]=="defined_plt" and depth<4 and rec["symbol"] not in ("_Unwind_Resume","__cxa_call_unexpected"):
                t=rec["target_va"]
                if 4<=int(current[t]["symbol_extent_bytes"])<=1024:todo.append((t,depth+1))
        rows[v]=dict(va=v,name=current[v]["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),asm=[[x.mnemonic,x.op_str] for x in ins],edges=es,model=current[v]["semantic_model"],machine=current[v]["machine_lift"])
    a.out.mkdir();(a.out/"notification-delete-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,roots=roots,bodies=list(rows.values())),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
