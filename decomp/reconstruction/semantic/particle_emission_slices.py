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
    for name,at,size in (("loop",0xf22c64,768),("exit",0xf98688,192),("entry",ROOT,264)):
        assert ROOT<=at<at+size<=ROOT+SIZE
        b=image.file_bytes(at,size);ins=list(dis.disasm(b,at));assert sum(i.size for i in ins)==size
        (a.out/(name+".asm")).write_text("\n".join(f"{i.address:08x}: {i.mnemonic} {i.op_str}" for i in ins)+"\n")
        rows.append(dict(name=name,va=at,size=size,sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]))
    paint=image.immutable(0x180d280,60);assert paint is not None
    targets=[0x180d280+v for v, in struct.iter_unpack("<i",paint)]
    assert all(0xfb7408<=t<0xfb74d8 and t%4==0 for t in targets)
    expected={0xfb7434,0xfb7464,0xfb7474,0xfb7484,0xfb7494,0xfb74a4,0xfb74b4,0xfb74c4}
    assert set(targets)<=expected
    (a.out/"particle-emission-slices.json").write_text(json.dumps(dict(elf_sha256=mc.lift.SHA,emission_body_sha256=SHA,emission_size=SIZE,slices=rows,paintball_table_hex=paint.hex(),paintball_targets=targets,coverage_credit=0),indent=2)+"\n")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
