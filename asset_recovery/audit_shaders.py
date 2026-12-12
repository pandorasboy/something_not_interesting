#!/usr/bin/env python3
"""Validate supplied v5 ESSL shader containers and separate supplier JSON."""
import argparse, csv, hashlib, json, stat, struct, zipfile, zlib
from pathlib import Path

SHADER_SHA = 'e8a440b75c290a58838ebd6b7ab39501956e2476469829c1dc96c849db6d2fb7'
CONFIG_SHA = 'a017687549108f8d1aa190ce82479938521f09a018c405e3a1394b85d142a896'
HEADER = ('path','bytes','sha256','crc32','format','status','stage','interface_hash_le','uniform_records','source_bytes','source_sha256','uniform_metadata')

def sha(b): return hashlib.sha256(b).hexdigest()

def parse_shader(b):
    p=0
    def take(n):
        nonlocal p
        if n<0 or p+n>len(b): raise ValueError('truncated shader at '+str(p))
        v=b[p:p+n]; p+=n; return v
    magic=take(4)
    if magic not in (b'VSH\x05',b'FSH\x05'): raise ValueError('unsupported shader signature/version')
    stage='vertex' if magic[0]==86 else 'fragment'
    interface_hash, count=struct.unpack('<IH',take(6))
    uniforms=[]
    for _ in range(count):
        n=take(1)[0]; name=take(n).decode('ascii')
        if not name or not name.isidentifier() or any(u[0]==name for u in uniforms): raise ValueError('invalid uniform name')
        kind,array_count,reg_index,reg_count=struct.unpack('<BBHH',take(6))
        uniforms.append((name,kind,array_count,reg_index,reg_count))
    size,=struct.unpack('<I',take(4)); source=take(size)
    if take(1)!=b'\0' or p!=len(b) or b'\0' in source: raise ValueError('invalid shader terminator/trailing bytes')
    source.decode('ascii')
    return stage,interface_hash,uniforms,source

def scan(archive,config):
    rows=[]; pairs={}; seen=set(); folded=set()
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            name=i.orig_filename.rstrip('/')
            if any(c in name for c in '\\\x00\t\r\n:') or any(p in ('','.','..') for p in name.split('/')) or name in seen: raise ValueError('unsafe/duplicate path '+name)
            seen.add(name)
            mode=stat.S_IFMT(i.external_attr>>16)
            if mode not in (0,stat.S_IFREG,stat.S_IFDIR) or (mode==stat.S_IFDIR and not i.is_dir()): raise ValueError('special member '+name)
            if i.is_dir(): continue
            if not name.startswith('shaders/android/essl/') or name.casefold() in folded: raise ValueError('unexpected path/case collision '+name)
            folded.add(name.casefold()); b=z.read(i); stage,h,u,s=parse_shader(b)
            suffix='.vs.bin' if stage=='vertex' else '.fs.bin'
            if not name.endswith(suffix): raise ValueError('stage/path mismatch '+name)
            pair=pairs.setdefault(name[:-len(suffix)],{})
            if stage in pair: raise ValueError('duplicate stage')
            pair[stage]=(h,s.decode('ascii'))
            rows.append((name,len(b),sha(b),f'{i.CRC:08x}','VSH/FSH v5 ESSL','parsed',stage,f'{h:08x}',len(u),len(s),sha(s),';'.join(':'.join(map(str,x)) for x in u)))
    for name,pair in pairs.items():
        if set(pair)!={'vertex','fragment'} or pair['vertex'][0]!=pair['fragment'][0]: raise ValueError('unmatched shader pair '+name)
    b=config.read_bytes(); data=json.loads(b.decode('utf-8'))
    if set(data)!={'supplier'} or not isinstance(data['supplier'],dict) or any(not isinstance(v,dict) for v in data['supplier'].values()): raise ValueError('unexpected config schema')
    # Root path assumed from separate assets attachment, not established by an APK listing.
    rows.append(('supplierconfig.json',len(b),sha(b),f'{zlib.crc32(b):08x}','JSON UTF-8','parsed','','','','','',''))
    return sorted(rows),pairs,data

def write(path,header,rows):
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(header);w.writerows(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('config',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    if sha(a.archive.read_bytes())!=SHADER_SHA or sha(a.config.read_bytes())!=CONFIG_SHA: p.error('input differs from pinned batch 004')
    rows,pairs,data=scan(a.archive,a.config);a.out.mkdir(parents=True,exist_ok=True)
    table=a.out/'SHADERS.tsv'; inv=a.out/'SHADERS_INVENTORY.tsv';write(table,HEADER,rows);write(inv,HEADER[:4],(r[:4] for r in rows))
    report={'archive_sha256':SHADER_SHA,'supplierconfig_sha256':CONFIG_SHA,'files':len(rows),'bytes':sum(r[1] for r in rows),'shader_files':len(rows)-1,'pairs':len(pairs),'uniform_records':sum(int(r[8]) for r in rows if r[8]!=''),'shader_source_bytes':sum(int(r[9]) for r in rows if r[9]!=''),'zip_crc_failures':0,'supplier_keys':sorted(data['supplier']),'config_path_assumption':'assets/supplierconfig.json; separate upload has no internal APK path','inventory_sha256':sha(inv.read_bytes()),'table_sha256':sha(table.read_bytes())}
    (a.out/'SHADERS_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__': main()
