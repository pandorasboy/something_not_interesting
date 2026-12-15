#!/usr/bin/env python3
"""Inspection only: remaining typed member teardown and direct dependencies."""
import argparse,json,pathlib
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS=(0x1544424,0x169eb4c,0x169ebe0,0x169ec74,0x169ed08,0x169f080,0x169f1a8,0x169f23c,0x169f2d0,0x169f520,0x169f648,0x169f92c,0x169f9c0,0x169fa54,0x169fae8,0x169fe34,0x169fff0,0x16a0084,0x16a0240,0x16a02d4,0x16a075c,0x16a0d38,0x16a2560,0x16a2afc,0x16a2cd8,0x16a78e4,0x16aa848,0x16ab214,0x16ab474,0x16abaf4,0x16ac314,0x16ac7bc,0x14e6ab0)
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
    a.out.mkdir();(a.out/"member-teardown-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,roots=list(ROOTS),bodies=list(rows.values())),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
