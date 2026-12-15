#!/usr/bin/env python3
"""Inspection only: exact typed deque and notification destruction dependency graph.
No coverage credit. Only authorized ELF, bounded target extents and actual PLT bindings."""
import argparse,json,pathlib,struct
from string_map_equality import sd,mc,sha,Cs,CS_ARCH_ARM64,CS_MODE_ARM,words
from deque_job_destroy import read
ROOTS=(0x1662f18,0x1674220,0x167ebe8,0x168089c,0x1682058,0x1686284,0x1688f54,0x1689d24,0x168b6bc,0x168d5c4,0x168d4b0,0x168d3fc,0x16981ec)
def main():
    p=argparse.ArgumentParser();p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);a=p.parse_args()
    current,base,ledger,rank,old=read(a.inputs)
    data=(a.inputs/"libgrowtopia.so").read_bytes();assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    saved={m["va"]:m for g in rank["groups"] for m in g["members"]};saved.update({m["va"]:m for m in rank["bounded_direct_dependencies"]})
    todo=[(v,0) for v in ROOTS];out={}
    while todo:
        v,depth=todo.pop(0)
        if v in out or depth>10:continue
        row=current[v];n,={x for x,_ in symbols[v]};assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
        assert n%4==0 and 4<=n<=2048 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        raw=image.file_bytes(v,n);aliases=sorted(a for _,a in symbols[v])
        body=dict(va=v,name=row["name"],size=n,aliases=aliases,body_sha256=sha(raw),modeled=bool(row["machine_lift"] or row["semantic_model"]),asm=[],edges=[])
        if v in saved:assert all(body[k]==saved[v][k] for k in ("name","size","aliases","body_sha256"))
        for x in dis.disasm(raw,v):
            body["asm"].append([x.address-v,x.mnemonic,x.op_str])
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:continue
            rec=mc.STUBS.get(t);body["edges"].append(dict(offset=x.address-v,target=t,binding=rec))
            if not rec or rec["kind"]!="defined_plt":continue
            assert words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in {a for _,a in symbols[rec["target_va"]]}
            if rec["symbol"] not in ("_Unwind_Resume","_ZN11ubiservices10RootObjectdlEPv") and "deallocate" not in rec["symbol"] and "freeMemory" not in rec["symbol"] and "decRefCount" not in rec["symbol"] and not any(s in rec["symbol"] for s in ("__cxa","pthread","_Znwm","_ZdlPv")):todo.append((rec["target_va"],depth+1))
        assert len(body["asm"])*4==n;out[v]=body
    a.out.mkdir();(a.out/"deque-construction-inspection.json").write_text(json.dumps(dict(elf_sha256=mc.lift.SHA,coverage_credit=0,roots=ROOTS,bodies=list(out.values())),separators=(",",":"))+"\n")
    print(f"{len(out)} inspected bodies; zero coverage credit")
if __name__=="__main__":main()
