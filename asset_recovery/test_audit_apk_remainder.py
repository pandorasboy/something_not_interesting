"""Synthetic regression fixtures for the bounded structural parsers."""
import hashlib, struct, unittest, zlib
from audit_apk_remainder import axml, dex, manifest_sections, stringpool, arsc
from audit_android_resources import resource_values
from merge_apk_inventory import combine


def chunk(kind, header_body, body):
    return struct.pack('<HHI',kind,8+len(header_body),8+len(header_body)+len(body))+header_body+body


def pool(strings):
    data=bytearray();offsets=[]
    for s in strings:
        b=s.encode('utf-8');offsets.append(len(data));data.extend(bytes([len(s),len(b)])+b+b'\0')
    data.extend(b'\0'*((-len(data))%4))
    return chunk(1,struct.pack('<5I',len(strings),0,256,28+4*len(strings),0),struct.pack('<'+'I'*len(offsets),*offsets)+data)


def xml():
    # Minimal binary XML with one tag and no attributes.
    common=struct.pack('<II',1,0xffffffff)
    tag=struct.pack('<II6H',0xffffffff,0,20,20,0,0,0,0)
    return chunk(3,b'',pool(['root'])+chunk(0x102,common,tag)+chunk(0x103,common,struct.pack('<II',0xffffffff,0)))


def dex_header_fixture():
    # Header-only structural fixture, not an executable DEX file.
    b=bytearray(112);b[:8]=b'dex\n037\0';struct.pack_into('<20I',b,32,112,112,0x12345678,*([0]*16),112)
    b[12:32]=hashlib.sha1(b[32:]).digest();struct.pack_into('<I',b,8,zlib.adler32(b[12:]));return bytes(b)


def table():
    gp=pool(['res/drawable/test.png']);tp=pool(['drawable']);kp=pool(['test'])
    cfg=struct.pack('<I',4)
    # One dense entry, one string value, default config. Package offsets relative to header.
    entry=struct.pack('<HHIHBBI',8,0,0,8,0,3,0)
    typ=chunk(0x201,struct.pack('<BBHII',1,0,0,1,28)+cfg,struct.pack('<I',0)+entry)
    name='fixture'.encode('utf-16le').ljust(256,b'\0')
    ph=struct.pack('<I',127)+name+struct.pack('<5I',288,0,288+len(tp),0,0)
    pkg=chunk(0x200,ph,tp+kp+typ)
    return chunk(2,struct.pack('<I',1),gp+pkg)

class RemainderTest(unittest.TestCase):
    def test_xml(self):
        b=xml();self.assertEqual(axml(b),[{'depth':0,'tag':'root','attrs':{}}])
        for bad in (b[:-1],b+b'x',b[:4]+struct.pack('<I',7)+b[8:]):
            with self.subTest(bad=bad),self.assertRaises((ValueError,struct.error)):axml(bad)
    def test_dex_checksum_and_bounds(self):
        b=dex_header_fixture();self.assertEqual(dex(b)['class_defs'],0)
        for bad in (b[:-1],b[:50]+b'\x01'+b[51:]):
            with self.subTest(bad=bad),self.assertRaises((ValueError,struct.error)):dex(bad)
        a=bytearray(b);struct.pack_into('<II',a,56,1,200);a[12:32]=hashlib.sha1(a[32:]).digest();struct.pack_into('<I',a,8,zlib.adler32(a[12:]))
        with self.assertRaises(ValueError):dex(bytes(a))
    def test_jar_folded_lines(self):
        self.assertEqual(manifest_sections(b'Manifest-Version: 1.0\r\n\r\nName: assets/foo\r\n bar\r\nSHA1-Digest: abc\r\n\r\n')[1],{'Name':'assets/foobar','SHA1-Digest':'abc'})
    def test_inventory_join(self):
        a=[("game/A.rttex","1","a"*64,"12345678")]
        r=[("classes.dex","2","b"*64,"12345678")]
        self.assertTrue(combine(a,r).splitlines()[1].startswith(b"assets/game/A.rttex\t"))
        for bad in ([a[0],("game/a.rttex","1","a"*64,"12345678")],[("../x","1","a"*64,"12345678")]):
            with self.assertRaises(ValueError):combine(bad,r)
        with self.assertRaises(ValueError):combine(a,[("lib/x","1","a"*64,"12345678")])
    def test_resource_table(self):
        b=table();self.assertEqual(arsc(b)[0]['name'],'fixture');v,r=resource_values(b)
        self.assertEqual(v,[(0x7f010000,'drawable','test','04000000',3,'res/drawable/test.png')]);self.assertEqual(r['configured_entries'],1)
        for bad in (b[:-1],b+b'x'):
            with self.subTest(bad=bad),self.assertRaises((ValueError,struct.error)):resource_values(bad)

if __name__=='__main__':unittest.main()
