#!/usr/bin/env python3
"""Join verified game byte metadata with committed path/reference index and audio inventory."""
import argparse, csv, hashlib
from pathlib import Path

GAME_SHA='26bbd4cbc2e43396c8a59aa43e525d11bbd8a40283332cdff72b98c37ebcd367'
AUDIO_SHA='8e8bdd22066d06dc0241f5f0744babfb7ea20d24ae51c72abf1f2b784db6cb2a'

def read(p):
    with p.open(encoding='utf-8',newline='') as f:
        r=csv.DictReader(f,delimiter='\t'); fields=r.fieldnames; rows={}
        for row in r:
            if row['path'] in rows: raise ValueError('duplicate path '+row['path'])
            rows[row['path']]=row
    return fields,rows

def write(p,fields,rows):
    with p.open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,delimiter='\t',lineterminator='\n',extrasaction='ignore'); w.writeheader(); w.writerows(rows[k] for k in sorted(rows))

def merge(byte_table,index,audio,out):
    if hashlib.sha256(byte_table.read_bytes()).hexdigest()!=GAME_SHA: raise ValueError('game byte table digest mismatch')
    if hashlib.sha256(audio.read_bytes()).hexdigest()!=AUDIO_SHA: raise ValueError('audio inventory digest mismatch')
    gf,g=read(byte_table); ix,refs=read(index); af,a=read(audio)
    present={k for k,v in refs.items() if v['status']!='absent_supplied_game'}
    if present!=set(g) or set(a)&set(g): raise ValueError('path mismatch')
    combined={}
    for k,r in refs.items():
        b=g.get(k,{})
        for field in ('format','status','width','height'):
            if b and r.get(field) and b.get(field)!=r[field]: raise ValueError(f'{k}: {field} mismatch')
        combined[k]={**r,**b,'metadata_scope':'verified_original_bytes' if b else 'absent reference'}
    out.mkdir(parents=True,exist_ok=True)
    write(out/'GAME.tsv',gf+[x for x in ix if x not in gf],combined)
    write(out/'ASSET_INVENTORY.tsv',af,{**a,**g})

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bytes',type=Path,required=True);p.add_argument('--index',type=Path,required=True);p.add_argument('--audio',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    x=p.parse_args(); merge(x.bytes,x.index,x.audio,x.out)
