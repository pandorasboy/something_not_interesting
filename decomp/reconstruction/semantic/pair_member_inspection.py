#!/usr/bin/env python3
"""Inspection only: remaining String, typed SmartPtr and typed Id pair constructors and direct dependencies."""
import argparse,json,pathlib
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS=(0x14ebff4,0x155c04c,0x1572808,0x159fba8,0x1662508,0x166810c,0x1673b24,0x167cda4,0x169a244,0x169a3f0,0x169a59c,0x169a748,0x14d82e4,0x155bff4,0x156cc34,0x1596628,0x15b2e5c,0x164b33c,0x164bdb0,0x164c370,0x164c930,0x155bf40,0x1556c0c,0x165f828,0x1556bb4,0x1675a5c,0x159c6f0)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    current,defined,base,rank=baseline.read(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    todo=[(v,0) for v in ROOTS];rows={}
    while todo:
        v,depth=todo.pop(0)
        if v in rows:continue
        n,={x for x,_ in symbols[v]};assert v in defined and n==int(current[v]["symbol_extent_bytes"]) and 4<=n<=2048 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n);ins=list(dis.disasm(raw,v));assert len(ins)*4==n
        es=[]
        for x in ins:
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:continue
            rec=mc.STUBS.get(t)
            es.append(dict(offset=x.address-v,target=t,binding=rec))
            if rec and rec["kind"]=="defined_plt" and depth<7 and rec['symbol'] not in ('_Unwind_Resume','__cxa_call_unexpected') and 4<=int(current[rec["target_va"]]["symbol_extent_bytes"])<=2048:todo.append((rec["target_va"],depth+1))
        rows[v]=dict(va=v,name=current[v]["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),asm=[[x.mnemonic,x.op_str] for x in ins],edges=es,model=current[v]["semantic_model"],machine=current[v]["machine_lift"])
    a.out.mkdir();(a.out/"pair-member-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,roots=list(ROOTS),bodies=list(rows.values())),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
