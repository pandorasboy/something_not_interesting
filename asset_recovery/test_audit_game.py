import struct, unittest, zlib
from audit_game import decode_rttex, sha

def pack(p):
    c=zlib.compress(p); h=bytearray(32); h[:6]=b'RTPACK'; struct.pack_into('<II',h,8,len(c),len(p)); h[16]=1
    return bytes(h)+c

def texture(alpha=1):
    p=bytearray(124); p[:6]=b'RTTXTR'; struct.pack_into('<5I',p,8,1,1,5121,1,1); p[28]=alpha; p[32]=1
    return bytes(p)+bytes(range(4 if alpha else 3))

class GameTest(unittest.TestCase):
    def test_rgba_rgb(self):
        self.assertEqual(decode_rttex(pack(texture()))[-1],sha(bytes(range(4))))
        self.assertEqual(decode_rttex(pack(texture(0)))[-1],sha(b'\x00\x01\x02\xff'))
    def test_reject(self):
        p=texture(); good=pack(p)
        for b in (good[:-1],good+b'x',pack(p[:-1]),pack(p+b'x'),pack(p[:32]+b'\x02'+p[33:]),pack(p[:28]+b'\x02'+p[29:])):
            with self.subTest(b=b[:20]),self.assertRaises((ValueError,zlib.error)): decode_rttex(b)
