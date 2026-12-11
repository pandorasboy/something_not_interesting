#!/usr/bin/env python3
"""Inspect exact EmitParticle loop and exits, plus PaintballColor table.
No native or defined-root coverage credit; retain bounded slices only.
"""
import argparse,hashlib,json,pathlib,struct
import matrix_closure as mc
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=0xf1f898
SIZE=614364
SHA="2159faae86abbee00d9837318f93c56a7aabf5599a248bd6abb4d95738b03a0f"
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data)
    assert {n for n,_ in symbols[ROOT]}=={SIZE}
    body=image.file_bytes(ROOT,SIZE);assert hashlib.sha256(body).hexdigest()==SHA
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.skipdata=True
    a.out.mkdir();rows=[]
    for name,at,size in (("loop",0xf22c64,768),("exit",0xf9865c,384),("return",0xf9888c,128),("entry",ROOT,264)):
        assert ROOT<=at<at+size<=ROOT+SIZE
        b=image.file_bytes(at,size);ins=list(dis.disasm(b,at));assert sum(i.size for i in ins)==size
        (a.out/(name+".asm")).write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
        rows.append(dict(name=name,va=at,size=size,sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]))
    paint=image.immutable(0x180d280,60);assert paint is not None
    targets=[0x180d280+v for v, in struct.iter_unpack("<i",paint)]
    assert all(0xfb7408<=t<0xfb74d8 and t%4==0 for t in targets)
    # Inspection must report actual table destinations before claiming any
    # semantics. A destination into a shared tail or logging arm is not
    # automatically a supported color configuration.
    paint_body=image.file_bytes(0xfb7408,208)
    assert {n for n,_ in symbols[0xfb7408]}=={208}
    paint_entries={hex(t):[f"{w:08x}" for w, in struct.iter_unpack("<I",paint_body[t-0xfb7408:min(t-0xfb7408+20,len(paint_body))])] for t in sorted(set(targets))}
    table=0x180bbb8;count=1395
    emit=image.immutable(table,count*4);assert emit is not None
    et=[table+v for v, in struct.iter_unpack("<i",emit)]
    assert all(ROOT<=t<ROOT+SIZE and t%4==0 for t in et)
    assert struct.unpack("<I",image.file_bytes(0xf22cf4,4))[0]==0xd61f0120
    # Classify the first few instructions only. This identifies candidate
    # arms for later exact full-path replay; no inferred semantics.
    candidates=[]
    for t in sorted(set(et)):
        bb=image.file_bytes(t,min(96,ROOT+SIZE-t))
        ins=list(dis.disasm(bb,t))
        branches=[dict(site=i.address,mnemonic=i.mnemonic,target=i.op_str) for i in ins if i.mnemonic in ("b","bl","br","blr","ret")]
        if not any(i["mnemonic"] in ("bl","blr") for i in branches) and any(i["mnemonic"]=="b" for i in branches):
            candidates.append(dict(target=t,types=[i+1 for i,v in enumerate(et) if v==t],asm=[f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins],first_edges=branches))
    (a.out/"emission-table-candidates.json").write_text(json.dumps(dict(table=table,count=count,table_sha256=hashlib.sha256(emit).hexdigest(),table_hex=emit.hex(),targets=et,candidates=candidates,coverage_credit=0),indent=2)+"\n")
    (a.out/"particle-emission-slices.json").write_text(json.dumps(dict(elf_sha256=mc.lift.SHA,emission_body_sha256=SHA,emission_size=SIZE,slices=rows,paintball_table_hex=paint.hex(),paintball_targets=targets,paintball_entry_words=paint_entries,emission_table_sha256=hashlib.sha256(emit).hexdigest(),coverage_credit=0),indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
