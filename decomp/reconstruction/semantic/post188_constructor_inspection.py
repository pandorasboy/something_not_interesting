#!/usr/bin/env python3
"""Inspection only: remaining forwarding and typed Id pair constructors and bounded direct dependencies, catalog188."""
import argparse,json,pathlib
import boost_member_dispatch as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUPS={"336248a282a9bce8299934014289c09dc14d4d02a3c176e77a72e7fd244d6d06":24,"3683644c3a524bcaf1d6dd8af15af27e71602b9bbbb288f430c08c9c6c5e1455":10}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    current,defined,base,rank=baseline.read(a.inputs)
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    roots=set()
    for g,n in GROUPS.items():
        pending={r["va"] for r in groups[g]["members"]}-base
        assert len(pending)==n and pending<=defined-base and not pending&baseline.ROOTS
        roots.update(pending)
    assert len(roots)==34 and not roots&baseline.EXCLUDED
    ROOTS=tuple(sorted(roots))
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
    a.out.mkdir();(a.out/"post188-constructor-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,source_catalog_artifact=baseline.CATALOG,source_inventory_sha256=baseline.INV_SHA,rank_artifact=baseline.RANK,roots=list(ROOTS),bodies=list(rows.values())),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
