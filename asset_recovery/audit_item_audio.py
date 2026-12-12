#!/usr/bin/env python3
"""Reproduce the full-Legacy-v5 audio-field and staff-row mapping tables."""
import argparse, csv, hashlib, re, struct
from pathlib import Path

ROOT_BLOB = 'a26cfb1831aabfc021fc54422c9f6882af299eba'
PITCH = (24,22,20,18,17,15,13,12,10,8,6,5,3,1)
HEADER = ('item_id','evidence_field','item_type','requested_path','resolved_path','items_dat_extra_file_hash','items_dat_extra_param','status','record_offset')

def fields(data):
    pos = 0
    def take(n):
        nonlocal pos
        if n < 0 or pos+n > len(data): raise ValueError(f'truncated at {pos}')
        v = data[pos:pos+n]; pos += n; return v
    def number(n): return int.from_bytes(take(n),'little')
    def string(): return take(number(2)).decode('latin-1')
    version, count = number(2), number(4)
    if version != 5 or count > (len(data)-6)//64: raise ValueError('not full Legacy v5')
    for expected in range(count):
        start = pos
        item = number(4)
        if item != expected: raise ValueError(f'non-dense ID {item} at {start}')
        take(2); kind = number(1); take(1); string()
        texture = string(); texture_hash = number(4)
        take(5); x,y = number(1),number(1); take(12)
        extra = string(); extra_hash, param = number(4),number(4)
        for _ in range(4): string()
        take(20)
        yield item,kind,texture,texture_hash,x,y,extra,extra_hash,param,start
    if pos != len(data): raise ValueError(f'trailing bytes at {pos}')

def mapping(data, note_source, paths):
    def status(p): return 'present' if p in paths else 'absent_supplied_audio'
    rows = []
    for item,kind,_,_,_,_,extra,h,param,start in fields(data):
        if re.search(r'\.(mp3|wav|ogg)$', extra, re.I):
            resolved = extra.replace('mp3','ogg')
            rows.append((item,'items.dat:extra_file',kind,extra,resolved,h,param,status(resolved),start))
    note_items = re.findall(r'\{(\d+),"(audio/notes/[^\"]+)",(-?\d+),(true|false)\}',note_source)
    if len(note_items)!=30 or len({r[0] for r in note_items})!=30: raise ValueError('unexpected note table')
    for item,prefix,off,drum in note_items:
        for y,pitch in enumerate(PITCH):
            note = (y+int(off))%7 if drum=='true' else max(0,min(25,pitch+int(off)))
            path = f'{prefix}{note}.wav'
            rows.append((int(item),f'AdvanceSong:staff_row={y}','',path,path,'','',status(path),''))
    return rows

def write_tsv(path, header, rows):
    with path.open('w',encoding='utf-8',newline='') as f:
        w = csv.writer(f,delimiter='\t',lineterminator='\n'); w.writerow(header); w.writerows(rows)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--web-root', type=Path, required=True)
    p.add_argument('--inventory', type=Path, required=True)
    p.add_argument('--mapping', type=Path, required=True)
    p.add_argument('--missing', type=Path, required=True)
    a = p.parse_args()
    data = (a.web_root/'items.dat').read_bytes()
    blob = hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()
    if blob != ROOT_BLOB: p.error('items.dat differs from pinned web snapshot')
    notes = (a.web_root/'reconstructed/src/rendering/music_notes_403.cpp').read_text()
    with a.inventory.open(encoding='utf-8',newline='') as f:
        paths = {r['path'] for r in csv.DictReader(f,delimiter='\t')}
    rows = mapping(data,notes,paths)
    missing = {}
    for row in rows:
        if row[7] != 'present': missing.setdefault(row[4],[]).append(str(row[0]))
    write_tsv(a.mapping,HEADER,rows)
    write_tsv(a.missing,('resolved_path','item_ids','status','evidence'),((path,','.join(dict.fromkeys(ids)),'absent_supplied_audio','items.dat extra_file or AdvanceSong; no CDN availability claim') for path,ids in sorted(missing.items())))
    print(f'{len(rows)} references; {len(missing)} unique absent paths')

if __name__ == '__main__': main()
