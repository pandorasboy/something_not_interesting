#!/usr/bin/env python3
"""Inspection only: GuardianArmor concrete child construction and shutdown closures."""
import argparse,json,pathlib
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,digest,words
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOTS=(0x11a1ee8,0x11a1fe0,0x11a3c34,0x11a4a94,0x11a53d0,0x11a5edc,0x11a40b0,0x11a4d4c)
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
            if rec and rec["kind"]=="defined_plt" and depth<2 and 4<=int(current[rec["target_va"]]["symbol_extent_bytes"])<=2048:todo.append((rec["target_va"],depth+1))
        rows[v]=dict(va=v,name=current[v]["name"],size=n,aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(raw),asm=[[x.mnemonic,x.op_str] for x in ins],edges=es,model=current[v]["semantic_model"],machine=current[v]["machine_lift"])
    proof=rb.Proof(image,text,symbols,rank,current)
    slots=[]
    for owner in ('GuardianArmorRenderObject::RoyalArmorData','GuardianArmorRenderObject::ArmorData'):
        t=proof.tables[owner];point=t['address_point'];slot=point+0x60;target,kind=image.defined_function(rb.relocation(image,slot),set(symbols))
        assert target in ROOTS and current[target]['name'].startswith(owner+'::SwitchOffClotingParticles(')
        slots.append(dict(owner=owner,point=point,table=t['vtable_symbol'],table_va=t['vtable_va'],slot=slot,target=target,relocation_kind=kind,rtti=proof.types['_ZTI'+t['vtable_symbol'][4:]]))
        punch=point+0x40;pt,pk=image.defined_function(rb.relocation(image,punch),set(symbols))
        assert pt in (0x11a40b0,0x11a4d4c) and current[pt]['name'].startswith(owner+'::TogglePunchEmitters(')
        slots[-1].update(punch_slot=punch,punch_target=pt,punch_relocation_kind=pk)
    a.out.mkdir();(a.out/"guardian-punch-inspection.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,coverage_credit=0,roots=list(ROOTS),bodies=list(rows.values()),child_slots=slots),separators=(",",":"))+"\n")
    print(f"{len(rows)} exact bodies inspected; no coverage credit")
if __name__=="__main__":main()
