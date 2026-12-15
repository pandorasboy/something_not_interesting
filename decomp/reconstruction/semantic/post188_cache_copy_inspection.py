#!/usr/bin/env python3
"""Inspection only: remaining scalar/vector and facade/AsyncResult pair constructors and byte copy closure."""
import argparse,json,pathlib
import pair_byte_copy as prior
import boost_member_dispatch as baseline
from ordered_tree_single_erase import pinned
import csv
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS=(0x1669594,0x1669710,0x1574b80,0x15755a8,0x1575fd0,0x15cbf24,0x15cd468,0x15cd9e4,0x15cdfd4,0x15ce938,0x15cf5e0,0x15cffdc,0x15d1244,0x15dd5f0,0x15ebb08,0x15fe528)
PARENT=16895480743
PARENT_SHA="1c80bede3543ec21b0444f29729d09a85db521c206ef28fe969d8e70c448ef18"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    current,defined,base,rank=baseline.read(a.inputs)
    ledger={int(r['elf_va'],16) for r in csv.DictReader(pinned(a.inputs/'latest'/'verified-delta.tsv',PARENT_SHA).decode().splitlines(),delimiter='\t')}
    assert len(ledger)==162 and ledger<=defined-base
    assert set(ROOTS)<=defined-base-set(ledger)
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
            if rec and rec["kind"]=="defined_plt" and depth<9 and rec['symbol'] not in ('_Unwind_Resume','__cxa_call_unexpected') and 4<=int(current[rec["target_va"]]["symbol_extent_bytes"])<=2048:todo.append((rec["target_va"],depth+1))
        rows[v]=dict(va=v,name=current[v]["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),asm=[[x.mnemonic,x.op_str] for x in ins],edges=es,model=current[v]["semantic_model"],machine=current[v]["machine_lift"])
    a.out.mkdir();(a.out/"post188-cache-copy-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,source_catalog_artifact=baseline.CATALOG,source_inventory_sha256=baseline.INV_SHA,rank_artifact=baseline.RANK,source_delta_artifact=PARENT,roots=list(ROOTS),bodies=list(rows.values())),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
