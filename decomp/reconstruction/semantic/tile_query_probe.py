#!/usr/bin/env python3
"""Hash-gated exact body diagnostics for pending Tile query candidates."""
import argparse
import hashlib
import json
import pathlib
import struct
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift

TARGETS={
    0x00b6f7a8:(148,"Tile::IsDisplayBox()"),
    0x00b788a8:(180,"Tile::IsDisguisableBackground() const"),
}

def main(elf,out):
    data=elf.read_bytes()
    digest=hashlib.sha256(data).hexdigest()
    if digest!=lift.SHA:raise ValueError(f"authorized ELF hash mismatch: {digest}")
    text,symbols=lift.read_elf(data)
    records=[]
    for va,(size,name) in TARGETS.items():
        aliases=symbols.get(va,[])
        if {s for s,_ in aliases}!={size}:
            raise ValueError(f"exact symbol extent mismatch at {va:x}: {aliases}")
        if name not in {n for _,n in aliases}:
            raise ValueError(f"expected symbol absent at {va:x}: {aliases}")
        if not text[3]<=va<va+size<=text[3]+text[5]:
            raise ValueError(f"target outside original executable text at {va:x}")
        offset=text[4]+va-text[3]
        code=data[offset:offset+size]
        words=[word[0] for word in struct.iter_unpack("<I",code)]
        ops,reason=lift.decode_body(words)
        records.append(dict(elf_va=f"{va:08x}",name=name,size=size,
            sha256=hashlib.sha256(code).hexdigest(),words=[f"{w:08x}" for w in words],
            ops=[list(op) for op in ops] if ops else None,decode_rejection=reason,
            unsupported_words=[dict(pc=f"{va+i*4:08x}",word=f"{word:08x}")
                for i,word in enumerate(words) if lift.decode(word) is None]))
    out.mkdir(parents=True,exist_ok=False)
    (out/"tile-query-probe.json").write_text(json.dumps(dict(elf_sha256=digest,targets=records),indent=2)+"\n")
    for row in records:
        print(f"{row['elf_va']} {row['name']} size={row['size']} sha256={row['sha256']} decode={row['decode_rejection']}")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--elf",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    args=p.parse_args();main(args.elf,args.out)
