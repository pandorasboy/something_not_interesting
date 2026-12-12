#!/usr/bin/env python3
"""Audit original game ZIP without modifying or publishing any original bytes."""
import argparse, collections, csv, hashlib, json, stat, struct, zipfile, zlib
from pathlib import Path

MAX_PIXELS = 4096 * 4096
ARCHIVE_SHA = 'e65610fe5f04d62a26c6b5ab581fc1515d6cbc159ed9998990fa75c4a5f3d5f7'
HEADER = ('path','bytes','sha256','crc32','format','status','width','height','original_width','original_height','channels','mips','rgba_sha256')

def sha(data): return hashlib.sha256(data).hexdigest()

def decode_rttex(b):
    """Independent strict reference for the existing web-port single-mip decoder."""
    if len(b) < 32 or b[:8] != b'RTPACK\0\0': raise ValueError('RTPACK magic')
    cs, ds = struct.unpack_from('<II', b, 8)
    if cs != len(b)-32 or b[16] != 1 or not 124 <= ds <= MAX_PIXELS*4+124:
        raise ValueError('RTPACK size/type')
    stream = zlib.decompressobj()
    raw = stream.decompress(b[32:], ds+1)
    if len(raw) != ds or not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError('RTPACK zlib length/trailing bytes')
    if raw[:6] != b'RTTXTR': raise ValueError('RTTXTR magic')
    h,w,t,oh,ow = struct.unpack_from('<5I', raw, 8)
    alpha, compressed = raw[28:30]
    mips, = struct.unpack_from('<I', raw, 32)
    if not (0 < w*h <= MAX_PIXELS and 0 < ow <= w and 0 < oh <= h): raise ValueError('dimensions')
    if t != 0x1401 or alpha not in (0,1) or compressed or mips != 1: raise ValueError('pixel format')
    c = 4 if alpha else 3
    pixels = raw[124:]
    if len(pixels) != w*h*c: raise ValueError('pixel count')
    if c == 3:
        rgba = bytearray(b'\xff' * (w*h*4))
        for j in range(3): rgba[j::4] = pixels[j::3]
        pixels = rgba
    return w,h,ow,oh,c,mips,sha(pixels)

def audit(archive):
    rows, seen, folded = [], set(), set()
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.orig_filename.rstrip('/')
            if any(c in name for c in '\\\x00\t\r\n:') or any(p in ('','.','..') for p in name.split('/')):
                raise ValueError('unsafe path: '+name)
            if name in seen: raise ValueError('duplicate member: '+name)
            seen.add(name)
            mode = stat.S_IFMT(info.external_attr >> 16)
            if mode not in (0,stat.S_IFREG,stat.S_IFDIR) or (mode == stat.S_IFDIR and not info.is_dir()): raise ValueError('special member: '+name)
            if info.is_dir(): continue
            if not name.startswith('game/') or name.casefold() in folded: raise ValueError('path/case collision: '+name)
            folded.add(name.casefold())
            b = z.read(info) # ZIP CRC checked
            base = (name,len(b),sha(b),f'{info.CRC:08x}')
            if name.endswith('.rttex'):
                rows.append(base+('RTPACK/RTTXTR','decoded_reference')+decode_rttex(b))
            else:
                # Do not infer valid image dimensions from a malformed signature.
                fmt = 'PNG-like' if b.startswith(b'\x89PNG\r\n\x1a') else 'unknown'
                status = 'invalid_png_signature' if fmt == 'PNG-like' and b[:8] != b'\x89PNG\r\n\x1a\n' else 'unclassified_not_decoded'
                rows.append(base+(fmt,status)+('',)*7)
    return sorted(rows)

def write(path, header, rows):
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n'); w.writerow(header); w.writerows(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path); p.add_argument('--out',type=Path,required=True)
    p.add_argument('--allow-unpinned',action='store_true'); a=p.parse_args()
    archive_sha=sha(a.archive.read_bytes())
    if archive_sha != ARCHIVE_SHA and not a.allow_unpinned: p.error('archive differs from pinned batch 002')
    rows=audit(a.archive); a.out.mkdir(parents=True,exist_ok=True)
    game=a.out/'GAME.tsv'; inventory=a.out/'GAME_INVENTORY.tsv'
    write(game,HEADER,rows); write(inventory,HEADER[:4],(r[:4] for r in rows))
    report={'batch':'002-game','archive_sha256':archive_sha,'files':len(rows),'uncompressed_bytes':sum(r[1] for r in rows),'statuses':dict(collections.Counter(r[5] for r in rows)),'duplicate_content_excess':len(rows)-len({r[2] for r in rows}),'path_list_sha256':sha(('\n'.join(r[0] for r in rows)+'\n').encode()),'manifest_sha256':sha(inventory.read_bytes()),'game_tsv_sha256':sha(game.read_bytes()),'web_runtime_tested':False}
    (a.out/'GAME_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2))

if __name__=='__main__': main()
