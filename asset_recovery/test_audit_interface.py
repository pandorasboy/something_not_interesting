import struct, unittest, zlib
from audit_interface import parse_font, unpack

def pack(raw):
    c=zlib.compress(raw);h=bytearray(32);h[:8]=b'RTPACK\0\0';struct.pack_into('<II',h,8,len(c),len(raw));h[16]=1
    return bytes(h)+c

def font():
    h=bytearray(152);h[:6]=b'RTFONT';struct.pack_into('<hh',h,10,12,12);struct.pack_into('<5h',h,18,32,33,4,1,1)
    glyph=struct.pack('<16h',0,0,1,1,0,0,*([0]*8),1,0)
    kerning=struct.pack('<hhbB',32,32,-1,0);state=struct.pack('<IB3s',0xffffff00,ord('w'),b'\0'*3)
    atlas=bytearray(124);atlas[:6]=b'RTTXTR';struct.pack_into('<5I',atlas,8,1,1,0x1401,1,1);atlas[28]=1;atlas[32]=1
    return bytes(h)+glyph+kerning+state+bytes(atlas)+b'\x01\x02\x03\xff'

class InterfaceTests(unittest.TestCase):
    def test_valid_font(self):
        atlas,fields,detail=parse_font(pack(font()));self.assertEqual(atlas[:6],(1,1,1,1,4,1));self.assertEqual(fields,(12,12,32,33,4,1,1,1,198));self.assertEqual(detail['unique_kerning_keys'],1)
    def test_bad_font(self):
        valid=font(); bad=bytearray(valid);struct.pack_into('<h',bad,152,2)
        for raw in (valid[:-1],valid[:180],bytes(bad),b'WRONG!'+valid[6:]):
            with self.subTest(n=len(raw)),self.assertRaises(ValueError): parse_font(pack(raw))
    def test_pack(self):
        b=pack(font());self.assertEqual(unpack(b),font())
        for x in (b[:-1],b+b'x',b'NOPE!!'+b[6:]):
            with self.assertRaises((ValueError,zlib.error)):unpack(x)
