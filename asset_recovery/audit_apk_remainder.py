#!/usr/bin/env python3
"""Read-only inventory and structural audit of the APK remainder (no assets/lib).
Outputs metadata, not extracted proprietary binaries. Requires Pillow for PNGs.
"""
import argparse, base64, collections, csv, hashlib, io, json, re, stat, struct, subprocess, tempfile, zipfile, zlib
from pathlib import Path
from PIL import Image

U16=lambda b,p:struct.unpack_from('<H',b,p)[0]
U32=lambda b,p:struct.unpack_from('<I',b,p)[0]
SHA=lambda b:hashlib.sha256(b).hexdigest()
WRAPPER="Remaining folders from growtopia.zip that wasn't touched before/"
HEADER=('path','bytes','sha256','crc32','format','status','details','jar_sha1_status')

def require(v,msg):
    if not v: raise ValueError(msg)

def chunks(b,start,end):
    p=start
    while p<end:
        require(p+8<=end,'truncated resource chunk')
        typ,h,n=struct.unpack_from('<HHI',b,p)
        require(8<=h<=n<=end-p,'invalid resource chunk size')
        yield typ,h,p,n
        p+=n
    require(p==end,'chunk EOF')

def stringpool(b,p,h,n):
    require(h>=28,'short string pool header')
    count,styles,flags,start,style_start=struct.unpack_from('<5I',b,p+8)
    require(h+4*(count+styles)<=start<=n and (style_start==0 or start<=style_start<=n),'string pool bounds')
    end=p+(style_start or n); out=[]
    def length8(q):
        require(q<end,'string length');a=b[q];q+=1
        if a&128: require(q<end,'string length');a=((a&127)<<8)|b[q];q+=1
        return a,q
    for i in range(count):
        q=p+start+U32(b,p+h+4*i);require(q<end,'string offset')
        if flags&256:
            _,q=length8(q);m,q=length8(q);require(q+m<end and b[q+m]==0,'UTF8 terminator');s=b[q:q+m].decode('utf-8')
        else:
            require(q+2<=end,'UTF16 length');m=U16(b,q);q+=2
            if m&32768: require(q+2<=end,'UTF16 length');m=((m&32767)<<16)|U16(b,q);q+=2
            require(q+2*m+2<=end and b[q+2*m:q+2*m+2]==b'\0\0','UTF16 terminator');s=b[q:q+2*m].decode('utf-16le',errors='surrogatepass')
        out.append(s)
    return out

def axml(b):
    typ,h,n=struct.unpack_from('<HHI',b);require(typ==3 and h==8 and n==len(b),'AXML header')
    strings=None;stack=[];nodes=[];ns=[]
    for typ,h,p,n in chunks(b,h,n):
        if typ==1: strings=stringpool(b,p,h,n);continue
        if typ==0x180: require((n-h)%4==0,'resource map');continue
        require(strings is not None and h>=16,'XML node header')
        def s(i):
            if i==0xffffffff:return ''
            require(i<len(strings),'string index');return strings[i]
        a=p+h
        if typ in (0x100,0x101):
            require(a+8<=p+n,'namespace size');v=(s(U32(b,a)),s(U32(b,a+4)))
            if typ==0x100:ns.append(v)
            else: require(ns and ns.pop()==v,'namespace mismatch')
        elif typ==0x102:
            require(a+20<=p+n,'start tag size');namespace,name=s(U32(b,a)),s(U32(b,a+4));offset,size,count=struct.unpack_from('<HHH',b,a+8)
            require(offset>=20 and size>=20 and a+offset+size*count<=p+n,'attribute bounds');attrs={}
            for j in range(count):
                q=a+offset+j*size;an,key,raw=struct.unpack_from('<III',b,q);sz,zero,t,val=struct.unpack_from('<HBBI',b,q+12);require(sz==8 and zero==0,'typed value')
                k=s(key);k=('android:'+k) if s(an)=='http://schemas.android.com/apk/res/android' else k
                v=s(raw) if raw!=0xffffffff else s(val) if t==3 else bool(val) if t==0x12 else val if t==0x10 else f'0x{val:08x}'
                attrs[k]=v
            nodes.append({'depth':len(stack),'tag':name,'attrs':attrs});stack.append((namespace,name))
        elif typ==0x103:
            require(a+8<=p+n and stack and stack.pop()==(s(U32(b,a)),s(U32(b,a+4))),'end tag mismatch')
        elif typ==0x104:require(a+12<=p+n,'CDATA bounds')
        else:raise ValueError(f'unsupported XML chunk {typ:x}')
    require(not stack and not ns and nodes,'unclosed XML');return nodes

def arsc(b):
    typ,h,n=struct.unpack_from('<HHI',b);require(typ==2 and h>=12 and n==len(b),'ARSC header');packages=[]
    for typ,h,p,n in chunks(b,h,n):
        if typ==1: stringpool(b,p,h,n)
        elif typ==0x200:
            require(h>=284,'package header');name=b[p+12:p+268].decode('utf-16le').split('\0')[0];sub=collections.Counter()
            for st,sh,sp,sn in chunks(b,p+h,p+n):
                sub[f'0x{st:04x}']+=1
                if st==1:stringpool(b,sp,sh,sn)
            packages.append({'id':U32(b,p+8),'name':name,'subchunks':dict(sub)})
    require(len(packages)==U32(b,8),'package count');return packages

def dex(b):
    require(len(b)>=112 and b[:4]==b'dex\n' and b[7]==0,'DEX magic')
    require(U32(b,8)==zlib.adler32(b[12:]) and b[12:32]==hashlib.sha1(b[32:]).digest(),'DEX checksums')
    f,h,end,ls,lo,mo,sc,so,tc,to,pc,po,fc,fo,mc,mm,cc,co,ds,do=struct.unpack_from('<20I',b,32)
    require(f==len(b) and h==112 and end==0x12345678 and do+ds==f,'DEX header')
    for cnt,off,width in [(sc,so,4),(tc,to,4),(pc,po,12),(fc,fo,8),(mc,mm,8),(cc,co,32)]:require(off+cnt*width<=f,'DEX table bounds')
    def leb(p):
        v=0
        for i in range(5):
            require(p<len(b),'ULEB EOF');x=b[p];p+=1;v|=(x&127)<<(7*i)
            if not x&128:return v,p
        raise ValueError('ULEB too long')
    # Only ASCII descriptors and identifiers are needed; non-ASCII MUTF8 strings are not reconstructed.
    def string(i):
        require(i<sc,'string index');p=U32(b,so+4*i);_,p=leb(p);q=b.index(0,p);return b[p:q].decode('ascii',errors='backslashreplace')
    def dtype(i): require(i<tc,'type index');return string(U32(b,to+4*i))
    def proto(i):
        require(i<pc,'proto index');_,ret,off=struct.unpack_from('<III',b,po+12*i);args=[]
        if off:
            count=U32(b,off);require(off+4+2*count<=f,'proto args');args=[dtype(U16(b,off+4+2*j)) for j in range(count)]
        return '('+''.join(args)+')'+dtype(ret)
    def method(i):
        require(i<mc,'method index');c,p,n=struct.unpack_from('<HHI',b,mm+8*i);return dtype(c),string(n),proto(p)
    classes=[];methods=[];calls=[];native_total=0;classgroups=collections.Counter()
    targets={'AppRenderer':{'onDrawFrame','onSurfaceChanged','onSurfaceCreated'},'AppGLSurfaceView':{'onTouchEvent','onPause','onResume'},'Main':{'onCreate'},'SharedActivity':{'onCreate','onDestroy','onKeyDown','onKeyUp','onPause','onResume','get_clipboard','toggle_keyboard'}}
    def callsites(code,owner,name,sig):
        units=U32(b,code+12);ins=struct.unpack_from('<'+'H'*units,b,code+16);i=0
        while i<units:
            op=ins[i]&255
            if op==0 and ins[i]!=0:
                # Payload pseudo-instructions must be skipped, not interpreted as opcodes.
                tag=ins[i]>>8;require(i+2<=units,'payload header')
                if tag==1:w=4+2*ins[i+1]
                elif tag==2:w=2+4*ins[i+1]
                elif tag==3:
                    require(i+4<=units,'array payload header');w=4+(ins[i+1]*(ins[i+2]+(ins[i+3]<<16))+1)//2
                else:raise ValueError('unknown payload')
            elif op in (0x01,0x04,0x07,0x21,0x27,0x28) or 0x0a<=op<=0x12 or op in (0x1d,0x1e,0) or 0x7b<=op<=0x8f or 0xb0<=op<=0xcf:w=1
            elif op in (0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29) or 0x2d<=op<=0x3d or 0x44<=op<=0x6d or 0x90<=op<=0xaf or 0xd0<=op<=0xe2:w=2
            elif op in (0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c) or 0x6e<=op<=0x72 or 0x74<=op<=0x78:w=3
            elif op==0x18:w=5
            else:raise ValueError(f'unsupported opcode {op:x} at {owner}.{name}+{i}')
            require(i+w<=units,'instruction bounds')
            if 0x6e<=op<=0x72 or 0x74<=op<=0x78:
                c,m,s=method(ins[i+1]);calls.append([owner,name,sig,i,f'{op:02x}',c,m,s])
            i+=w
        require(i==units,'instruction EOF')
    for i in range(cc):
        ci,flags,sup,interfaces,source,ann,off,static=struct.unpack_from('<8I',b,co+32*i);name=dtype(ci);parts=name.lstrip('L').split('/');classgroups['/'.join(parts[:min(3,len(parts)-1)])]+=1
        app=name.startswith(('Lcom/rtsoft/','Lcom/osgtqol/'))
        if app:classes.append({'class':name,'super':dtype(sup) if sup!=0xffffffff else '', 'flags':hex(flags)})
        if not off:continue
        counts=[]
        for j in range(4):v,off=leb(off);counts.append(v)
        for count in counts[:2]:
            idx=0
            for j in range(count):delta,off=leb(off);idx+=delta;_,off=leb(off);require(idx<fc,'field index')
        for count in counts[2:]:
            idx=0
            for j in range(count):
                delta,off=leb(off);idx+=delta;flags,off=leb(off);code,off=leb(off);require(idx<mc,'method index');native=bool(flags&0x100);native_total+=native
                if code:require(code%4==0 and code+16<=f and code+16+2*U32(b,code+12)<=f,'code item bounds')
                if app:
                    owner,n,sig=method(idx);require(owner==name,'method owner');
                    if code and n in targets.get(owner.rsplit('/',1)[-1].rstrip(';'),set()):callsites(code,owner,n,sig)
                    methods.append({'class':name,'method':n,'descriptor':sig,'flags':hex(flags),'native':native,'code_offset':code,'insn_units':U32(b,code+12) if code else 0,'code_sha256':SHA(b[code+16:code+16+2*U32(b,code+12)]) if code else ''})
    return {'version':b[4:7].decode(),'strings':sc,'types':tc,'protos':pc,'fields':fc,'method_ids':mc,'class_defs':cc,'native_methods':native_total,'app_classes':classes,'app_methods':methods,'scoped_callsites':calls,'package_groups':dict(classgroups.most_common(25))}

def manifest_sections(b):
    sections=[]
    for part in re.split(rb'\r?\n\r?\n',b):
        fields={}
        for l in re.sub(rb'\r?\n ',b'',part).splitlines():
            if b': ' in l:
                k,v=l.split(b': ',1);fields[k.decode('ascii')]=v.decode('utf-8')
        if fields:sections.append(fields)
    return sections

def scan(archive,out,asset_zips=(),supplier=None):
    data={};fold=set()
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            if i.is_dir():continue
            require(i.filename.startswith(WRAPPER),'wrapper mismatch');name=i.filename[len(WRAPPER):]
            require(all(p not in ('','.','..') for p in name.split('/')) and not any(c in name for c in '\\\0\t\n\r:') and not name.startswith(('assets/','lib/')) and name.casefold() not in fold,'unsafe or duplicate member')
            require(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'nonregular file');fold.add(name.casefold());data[name]=z.read(i)
    mf=data['META-INF/MANIFEST.MF'];sf=data['META-INF/GROWMODD.SF'];signed={s['Name']:s['SHA1-Digest'] for s in manifest_sections(mf) if 'Name'in s};require(len(signed)==len(manifest_sections(mf))-1,'duplicate manifest entries')
    def signed_status(name,b):return 'not_listed' if name not in signed else 'match' if base64.b64encode(hashlib.sha1(b).digest()).decode()==signed[name] else 'mismatch'
    report={'archive_sha256':SHA(archive.read_bytes()),'files':len(data),'bytes':sum(map(len,data.values())),'zip_crc_failures':0,'wrapper':WRAPPER,'dex':{},'signature':{'listed_entries':len(signed),'sf_manifest_digest_matches':manifest_sections(sf)[0]['SHA1-Digest-Manifest']==base64.b64encode(hashlib.sha1(mf).digest()).decode()}}
    rows=[];manifest=None
    for name,b in sorted(data.items()):
        status='parsed';details='';fmt='opaque';j=signed_status(name,b)
        if name.endswith('.dex'):
            fmt='DEX';d=dex(b);report['dex'][name]=d;details=';'.join(f'{k}={d[k]}' for k in ('version','class_defs','method_ids','native_methods'));status='checksums_and_tables_valid'
        elif name.endswith('.xml'):
            fmt='binary AXML';nodes=axml(b);details=f'root={nodes[0]["tag"]};elements={len(nodes)}'
            if name=='AndroidManifest.xml':manifest=nodes
        elif name.endswith('.png'):
            fmt='PNG';im=Image.open(io.BytesIO(b));im.verify();im=Image.open(io.BytesIO(b));im.load();details=f'{im.width}x{im.height};{im.mode}';status='decoded'
        elif name=='resources.arsc':fmt='ARSC';report['resource_packages']=arsc(b);status='chunk_structure_valid';details=f'packages={len(report["resource_packages"])}'
        elif name.endswith('.kotlin_builtins'):
            fmt='Kotlin builtins';count=struct.unpack_from('>I',b)[0];require(0<count<=16 and 4+4*count<len(b),'builtins header');details='version='+'.'.join(map(str,struct.unpack_from('>'+('I'*count),b,4)));status='header_valid_payload_not_decoded'
        elif name.endswith(('.MF','.SF')):fmt='JAR manifest';details=f'sections={len(manifest_sections(b))}'
        elif name.endswith('.RSA'):fmt='PKCS7';status='signature_checked_separately'
        elif name.endswith(('.txt','.properties')):fmt='UTF-8';b.decode('utf-8');status='decoded'
        else:status='opaque_hashed';fmt='SDK data'
        rows.append((name,len(b),SHA(b),f'{zlib.crc32(b):08x}',fmt,status,details,j))
    report['formats']=dict(collections.Counter(r[4] for r in rows));report['signature']['supplied_entries']=dict(collections.Counter(r[7] for r in rows));report['signature']['asset_checks']={}
    for archive in asset_zips:
        with zipfile.ZipFile(archive) as z:
            counts=collections.Counter();mismatches=[]
            for i in z.infolist():
                if i.is_dir():continue
                name='assets/'+i.filename.removeprefix('assets/');result=signed_status(name,z.read(i));counts[result]+=1
                if result!='match':mismatches.append(name)
            report['signature']['asset_checks'][archive.name]={'counts':dict(counts),'nonmatching_paths':mismatches}
    if supplier:report['signature']['asset_checks']['supplierconfig.json']={'status':signed_status('assets/supplierconfig.json',supplier.read_bytes())}
    report['signature']['asset_path_list_sha256']=SHA(('\n'.join(sorted(x.removeprefix('assets/') for x in signed if x.startswith('assets/')))+'\n').encode());report['signature']['asset_path_count']=sum(x.startswith('assets/') for x in signed);report['signature']['manifest_path_groups']=dict(collections.Counter(x.split('/')[0] for x in signed))
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp);(p/'sig').write_bytes(data['META-INF/GROWMODD.RSA']);(p/'sf').write_bytes(sf)
        try:
            r=subprocess.run(['openssl','cms','-verify','-binary','-inform','DER','-in',str(p/'sig'),'-content',str(p/'sf'),'-noverify','-out',str(p/'out')],capture_output=True)
            report['signature']['pkcs7_detached_signature_valid']=r.returncode==0;report['signature']['pkcs7_note']='certificate trust not evaluated; v2/v3 signing block unavailable'
        except FileNotFoundError:report['signature']['pkcs7_detached_signature_valid']=None
    out.mkdir(parents=True,exist_ok=True)
    def tsv(path,header,rows):
        with path.open('w',encoding='utf-8',newline='') as f:w=csv.writer(f,delimiter='\t',lineterminator='\n');w.writerow(header);w.writerows(rows)
    tsv(out/'APK_REMAINDER.tsv',HEADER,rows);tsv(out/'APK_REMAINDER_INVENTORY.tsv',HEADER[:4],(r[:4] for r in rows));report['table_sha256']=SHA((out/'APK_REMAINDER.tsv').read_bytes());report['inventory_sha256']=SHA((out/'APK_REMAINDER_INVENTORY.tsv').read_bytes())
    (out/'ANDROID_MANIFEST_METADATA.json').write_text(json.dumps(manifest,indent=2)+'\n');
    meth=[];calls=[]
    for file,d in report['dex'].items():
        for c in d.pop('scoped_callsites'):calls.append([file,*c])
        for m in d.pop('app_methods'):meth.append([file,*m.values()])
    tsv(out/'ANDROID_APP_METHODS.tsv',('dex','class','method','descriptor','flags','native','code_offset','insn_units','code_sha256'),meth)
    tsv(out/'ANDROID_SCOPED_CALLS.tsv',('dex','caller_class','caller_method','caller_descriptor','code_unit_offset','opcode_hex','callee_class','callee_method','callee_descriptor'),calls);report['scoped_callsite_rows']=len(calls);report['app_method_rows']=len(meth);report['app_native_rows']=sum(x[5] for x in meth);(out/'APK_REMAINDER_VALIDATION.json').write_text(json.dumps(report,indent=2)+'\n')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--out',type=Path,required=True);p.add_argument('--asset-zip',type=Path,action='append',default=[]);p.add_argument('--supplier',type=Path);a=p.parse_args();print(json.dumps(scan(a.archive,a.out,a.asset_zip,a.supplier),indent=2))
