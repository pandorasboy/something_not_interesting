#!/usr/bin/env python3
"""Reproduce the APK-relative metadata-only inventory (excluding native libraries)."""
import argparse, csv, hashlib, json
from pathlib import Path
ASSETS_SHA='45927e1c82338f51f08b9be999873a37bec6bca39b4bf2dfaf00111c172d493b'
REMAINDER_SHA='984c9ba1ea4daa0bc3c1d4277f38a0aa78d93b9a0e17dc5b60d2fb752a23f951'
PATH_SHA='b517195ded9ffa219d770eb442f16bd5dfd9ede03db2cd66cb9e321a80ed7d7b'
APK_SHA='d8148b0f00b34aa2496decd2c759284f51fbc0627fc8d3923f27cacc2be25b25'
HEADER=('path','bytes','sha256','crc32')

def sha(b):return hashlib.sha256(b).hexdigest()

def read(path,digest):
    b=path.read_bytes()
    if sha(b)!=digest:raise ValueError('inventory digest mismatch '+str(path))
    lines=b.decode('utf-8').splitlines();r=csv.reader(lines,delimiter='\t');header=tuple(next(r))
    if header!=HEADER:raise ValueError('inventory header')
    return list(r)

def combine(assets,remainder):
    out=[];fold=set()
    for prefix,rows in [('assets/',assets),('',remainder)]:
        for name,size,digest,crc in rows:
            if any(p in ('','.','..') for p in name.split('/')) or any(c in name for c in '\\:\0\r\n\t') or not prefix and name.startswith(('assets/','lib/')):raise ValueError('unsafe path '+name)
            name=prefix+name
            if name.casefold() in fold:raise ValueError('duplicate path '+name)
            fold.add(name.casefold());out.append((name,size,digest,crc))
    return ('\t'.join(HEADER)+'\n'+''.join('\t'.join(r)+'\n' for r in sorted(out))).encode('utf-8')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--assets',type=Path,required=True);p.add_argument('--remainder',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    assets=read(a.assets,ASSETS_SHA);rem=read(a.remainder,REMAINDER_SHA)
    if sha(('\n'.join(sorted(r[0] for r in assets))+'\n').encode())!=PATH_SHA:raise ValueError('signed asset path set mismatch')
    b=combine(assets,rem)
    if sha(b)!=APK_SHA or len(assets)+len(rem)!=2165 or sum(int(r[1]) for r in assets+rem)!=160234332:raise ValueError('cumulative inventory mismatch')
    a.out.write_bytes(b);print(f'2165 files; SHA-256 {APK_SHA}')

if __name__=='__main__':main()
