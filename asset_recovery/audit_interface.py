#!/usr/bin/env python3
"""Inventory original interface ZIP; never write original or decoded pixels to disk."""
import argparse, collections, csv, hashlib, io, json, stat, struct, zipfile, zlib
from pathlib import Path
from PIL import Image
from audit_game import decode_rttex, MAX_PIXELS, sha

ARCHIVE_SHA='98edf75ece71346771b091bf3118eed363abecb9086e9d6ff013882bba16d3da'
HEADER=('path','bytes','sha256','crc32','format','status','width','height','original_width','original_height','channels','mips','rgba_sha256','line_height','font_size','first_char','last_char_exclusive','space_width','glyph_count','kerning_count','state_count','atlas_offset','notes')

def unpack(b):
    if len(b)<32 or b[:8]!=b'RTPACK\0\0': raise ValueError('RTPACK magic')
    c,d=struct.unpack_from('<II',b,8)
    if c!=len(b)-32 or b[16]!=1 or not 0<d<=MAX_PIXELS*4+124: raise ValueError('RTPACK size/type')
    s=zlib.decompressobj(); r=s.decompress(b[32:],d+1)
    if len(r)!=d or not s.eof or s.unused_data or s.unconsumed_tail: raise ValueError('zlib length/trailing bytes')
    return r

def parse_font(b):
    r=unpack(b)
    if len(r)<152 or r[:6]!=b'RTFONT': raise ValueError('font header')
    lh,fs=struct.unpack_from('<hh',r,10)
    first,last,space,states,kern=struct.unpack_from('<5h',r,18)
    if min(lh,fs)<=0 or not 0<=first<=last or min(space,states,kern)<0: raise ValueError('font counts')
    n=last-first; off=152+32*n+6*kern+8*states
    if off+124>len(r): raise ValueError('font tables truncated')
    raw=r[off:]; c=zlib.compress(raw); h=bytearray(32); h[:8]=b'RTPACK\0\0'; struct.pack_into('<II',h,8,len(c),len(raw)); h[16]=1
    atlas=decode_rttex(bytes(h)+c)
    w,ht=atlas[:2]
    glyphs=[struct.unpack_from('<16h',r,152+32*j) for j in range(n)]
    for x,y,gw,gh,*_ in glyphs:
        if min(x,y,gw,gh)<0 or x+gw>w or y+gh>ht: raise ValueError('glyph bounds')
    pairs=[struct.unpack_from('<hhbB',r,152+32*n+6*j) for j in range(kern)]
    colors=[struct.unpack_from('<IB3s',r,152+32*n+6*kern+8*j) for j in range(states)]
    keys={b+a*256 for a,b,*_ in pairs}
    return atlas,(lh,fs,first,last,space,n,kern,states,off),{'unique_kerning_keys':len(keys),'unique_kerning_pairs':len({(a,b) for a,b,*_ in pairs}),'unique_color_codes':len({c for _,c,_ in colors})}

def audit(path):
    rows=[]; seen=set(); folded=set(); fonts={}; text_stats={}
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            name=i.orig_filename.rstrip('/')
            if any(c in name for c in '\\:\x00\t\r\n') or any(p in ('','.','..') for p in name.split('/')): raise ValueError('unsafe path')
            if name in seen: raise ValueError('duplicate ZIP path')
            seen.add(name)
            mode=stat.S_IFMT(i.external_attr>>16)
            if mode not in (0,stat.S_IFREG,stat.S_IFDIR) or (mode==stat.S_IFDIR and not i.is_dir()): raise ValueError('special member')
            if i.is_dir(): continue
            if not name.startswith('interface/') or name.casefold() in folded: raise ValueError('path/case collision')
            folded.add(name.casefold()); b=z.read(i); ext=Path(name).suffix
            base=(name,len(b),sha(b),f'{i.CRC:08x}'); atlas=('',)*7; fm=('',)*9; note=''
            if ext=='.rttex': fmt,status='RTPACK/RTTXTR','decoded_reference'; atlas=decode_rttex(b)
            elif ext=='.rtfont':
                fmt,status='RTPACK/RTFONT/RTTXTR','decoded_reference'; atlas,fm,detail=parse_font(b); fonts[name]={**dict(zip(HEADER[13:22],fm)),**detail,'atlas_width':atlas[0],'atlas_height':atlas[1],'rgba_sha256':atlas[-1]}
            elif ext=='.psd':
                fmt,status='PSD','composite_decoded'; im=Image.open(io.BytesIO(b)); im.load(); w,h=im.size; atlas=(w,h,w,h,len(im.getbands()),'',sha(im.convert('RGBA').tobytes())); note=f'Pillow composite; mode={im.mode}; frames={getattr(im,"n_frames",1)}; layers not validated'
            elif ext in ('.txt','.json'):
                try: t=b.decode('utf-8'); fmt='UTF-8'
                except UnicodeDecodeError:
                    t=b.decode('latin-1'); fmt='legacy-8-bit'
                status='text_decoded'; note=f'lines={len(t.splitlines())}; encoding not inferred for legacy bytes'
                if ext=='.json':
                    v=json.loads(t); fmt,status='JSON ('+fmt+')','json_parsed'; note=f'root={type(v).__name__}; entries={len(v)}'
                text_stats[name]=note
            else: raise ValueError('unknown format '+name)
            rows.append(base+(fmt,status)+atlas+fm+(note,))
    for name in seen:
        if name.casefold() in folded and any(str(p).casefold() in folded for p in Path(name).parents): raise ValueError('file/directory collision')
    return sorted(rows),fonts,text_stats

def write(path,header,rows):
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(header);w.writerows(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args(); digest=sha(a.archive.read_bytes())
    if digest!=ARCHIVE_SHA: p.error('archive differs from pinned Batch 003')
    rows,fonts,texts=audit(a.archive);a.out.mkdir(parents=True,exist_ok=True);table=a.out/'INTERFACE_BYTES.tsv';inv=a.out/'INTERFACE_INVENTORY.tsv'
    write(table,HEADER,rows);write(inv,HEADER[:4],(r[:4] for r in rows));report={'archive_sha256':digest,'files':len(rows),'uncompressed_bytes':sum(r[1] for r in rows),'zip_crc_failures':0,'duplicate_content_excess':len(rows)-len({r[2] for r in rows}),'case_collision_count':0,'formats':dict(collections.Counter(r[4] for r in rows)),'statuses':dict(collections.Counter(r[5] for r in rows)),'path_sha256':sha(('\n'.join(r[0] for r in rows)+'\n').encode()),'inventory_sha256':sha(inv.read_bytes()),'byte_table_sha256':sha(table.read_bytes()),'fonts':fonts,'text_metadata':texts,'browser_runtime_tested':False};(a.out/'INTERFACE_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__': main()
