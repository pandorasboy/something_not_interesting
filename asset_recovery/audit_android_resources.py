#!/usr/bin/env python3
"""Resolve file-backed Android resources and selected manifest resource IDs.
Supports the dense v4.03 ResTable_type layout present in the supplied archive.
Does not recreate resource files or reinterpret Android framework resources.
"""
import argparse, collections, csv, json, struct, zipfile
from pathlib import Path
from audit_apk_remainder import WRAPPER, chunks, stringpool, require, U16, U32, axml, SHA

PINNED_SHA='68757ba56651d89ecf587d0fa429194b83f9651dc0d56da295dbd5f6d18fe2a8'

def resource_values(b):
    typ,h,n=struct.unpack_from('<HHI',b);require(typ==2 and h>=12 and n==len(b),'ARSC header')
    strings=None;values=[];seen_ids=set();counts=collections.Counter();pkgs=0
    for typ,h,p,n in chunks(b,h,n):
        if typ==1:
            require(strings is None,'duplicate global pool');strings=stringpool(b,p,h,n);continue
        require(typ==0x200 and strings is not None and h>=284,'package header');pkgs+=1
        pkg=U32(b,p+8);require(pkg<=255,'package ID');typeoff=U32(b,p+284) if h>=288 else 0
        def pool(off):
            require(h<=off<=n-8,'package string pool offset');pt,ph,pn=struct.unpack_from('<HHI',b,p+off);require(pt==1 and 28<=ph<=pn<=n-off,'package string pool');return stringpool(b,p+off,ph,pn)
        types=pool(U32(b,p+268));keys=pool(U32(b,p+276))
        for t,hh,q,nn in chunks(b,p+h,p+n):
            if t!=0x201:continue
            require(hh>=24,'type header');tid,flags,reserved,entry_count,entry_start=struct.unpack_from('<BBHII',b,q+8)
            require(flags==0 and reserved==0 and 1<=tid<=len(types) and tid+typeoff<=255 and entry_count<=65536,'unsupported type layout')
            config_size=U32(b,q+20);require(4<=config_size<=hh-20 and hh+4*entry_count<=entry_start<=nn,'type/config bounds')
            config=b[q+20:q+20+config_size].hex();counts['type_chunks']+=1
            def value(at):
                require(at+8<=q+nn,'value bounds');sz,z,dt,data=struct.unpack_from('<HBBI',b,at);require(sz==8 and z==0,'invalid typed value')
                if dt==3:require(data<len(strings),'value string index');return dt,strings[data]
                return dt,data
            for i in range(entry_count):
                off=U32(b,q+hh+4*i)
                if off==0xffffffff:continue
                at=q+entry_start+off;require(at+8<=q+nn,'entry bounds');size,ef,key=struct.unpack_from('<HHI',b,at);require(8<=size<=q+nn-at and key<len(keys) and not(ef&~7),'entry header')
                rid=(pkg<<24)|((tid+typeoff)<<16)|i;seen_ids.add(rid);counts['configured_entries']+=1
                if ef&1:
                    require(size>=16,'complex entry');num=U32(b,at+12);require(at+size+12*num<=q+nn,'map bounds');counts['complex_entries']+=1
                    for j in range(num):value(at+size+12*j+4);counts['map_values']+=1
                else:
                    dt,data=value(at+size);counts['simple_entries']+=1
                    values.append((rid,types[tid-1],keys[key],config,dt,data))
    require(pkgs==U32(b,8),'package count');counts['unique_resource_ids']=len(seen_ids)
    return values,dict(counts)

def scan(archive,out):
    require(SHA(archive.read_bytes())==PINNED_SHA,'archive hash mismatch')
    with zipfile.ZipFile(archive) as z:
        names={i.filename.removeprefix(WRAPPER) for i in z.infolist() if not i.is_dir()};b=z.read(WRAPPER+'resources.arsc');nodes=axml(z.read(WRAPPER+'AndroidManifest.xml'))
    vals,counts=resource_values(b);refs=[];selected=[];targets={int(v,16) for node in nodes for v in node['attrs'].values() if isinstance(v,str) and v.startswith('0x7f') and len(v)==10}
    for rid,t,k,c,dt,v in vals:
        if dt==3 and v.startswith('res/'):
            refs.append((f'0x{rid:08x}',t,k,c,v,'present' if v in names else 'absent_supplied_remainder'))
        if rid in targets:
            # File paths, references, numeric values, and default strings only; localized strings are not exported.
            shown=v if dt!=3 or v.startswith('res/') or not any(bytes.fromhex(c)[4:]) else '(localized/configured string not exported)'
            selected.append((f'0x{rid:08x}',t,k,c,f'0x{dt:02x}',shown))
    out.mkdir(parents=True,exist_ok=True)
    def write(path,header,rows):
        with path.open('w',encoding='utf-8',newline='') as f:w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(header);w.writerows(sorted(rows))
    write(out/'ANDROID_RESOURCE_PATHS.tsv',('resource_id','type','key','config_hex','path','status'),refs)
    write(out/'ANDROID_MANIFEST_RESOURCES.tsv',('resource_id','type','key','config_hex','value_type','value'),selected)
    paths={r[4] for r in refs};resfiles={n for n in names if n.startswith('res/')};report={**counts,'file_reference_rows':len(refs),'unique_file_paths':len(paths),'missing_paths':sorted(paths-names),'unreferenced_supplied_res_files':sorted(resfiles-paths),'manifest_target_ids':len(targets),'resolved_manifest_target_ids':len({int(r[0],16) for r in selected}),'scope':'dense simple and complex entry bounds and typed values; file paths and selected manifest IDs only; no style resolution or Android rendering'}
    (out/'ANDROID_RESOURCE_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n');return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--out',type=Path,required=True);a=p.parse_args();print(json.dumps(scan(a.archive,a.out),indent=2))
