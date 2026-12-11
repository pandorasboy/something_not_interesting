#!/usr/bin/env python3
"""Exact ParticleEmitter initialization jump table and small branch selection.
Inspection only, no coverage credit.
"""
import argparse,hashlib,json,pathlib,struct
import matrix_closure as mc
ROOT=0xf1bd18
SIZE=14868
TABLE=0x180a5ec
COUNT=0x573
TARGETS=(0xf1be20,0xf1be30,0xf1be40,0xf1be74,0xf1be84,0xf1bea0,0xf1beb0,0xf1becc,0xf1bee4,0xf1bf24,0xf1bf30,0xf1bf48,0xf1bf7c,0xf1bf8c)
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);stubs=mc.df.exact_stubs(image,symbols)
    raw=image.file_bytes(ROOT,SIZE)
    assert {n for n,_ in symbols[ROOT]}=={SIZE} and hashlib.sha256(raw).hexdigest()=="b0eff9da1c38b292614bc426879c8f9d6f6a4e3c2be796773bf8400f5bc60945"
    assert struct.unpack("<I",image.file_bytes(0xf1be1c,4))[0]==0xd61f0180
    b=image.immutable(TABLE,COUNT*4);assert b is not None
    targets=[TABLE+i for i, in struct.iter_unpack("<i",b)]
    assert all(ROOT<=x<ROOT+SIZE and x%4==0 for x in targets)
    selected={hex(t):[i+1 for i,v in enumerate(targets) if v==t] for t in TARGETS}
    assert all(selected.values())
    constants={hex(v):image.immutable(v,n).hex() for v,n in ((0x18088e0,16),(0x17e37e0,4))}
    deps={}
    for plt,va in ((0x966850,0xbe8824),(0x9252e0,0xb330cc)):
        rec=stubs[plt];assert rec["kind"]=="defined_plt" and rec["target_va"]==va
        n,=set(n for n,_ in symbols[va]);blob=image.file_bytes(va,n)
        deps[hex(va)]=dict(size=n,binding=rec,words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)],sha256=hashlib.sha256(blob).hexdigest())
    a.out.mkdir();(a.out/"particle-init-table.json").write_text(json.dumps(dict(elf_sha256=mc.lift.SHA,root=ROOT,size=SIZE,table=TABLE,count=COUNT,table_sha256=hashlib.sha256(b).hexdigest(),table_hex=b.hex(),selected=selected,constants=constants,dependencies=deps,coverage_credit=0),indent=2)+"\n")
    print(json.dumps(dict(selected=selected,constants=constants,coverage_credit=0)))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
