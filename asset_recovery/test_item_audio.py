import struct, unittest
from audit_item_audio import fields

def string(s):
    b=s.encode(); return struct.pack('<H',len(b))+b

def record(i):
    return (struct.pack('<IHBB',i,0,12,0)+string('encrypted')+string('tiles.rttex')+struct.pack('<I',123)+bytes(5)+bytes([7,9])+bytes(12)+string('audio/mp3/theme.mp3')+struct.pack('<II',456,400)+string('')*4+bytes(20))

class TestItems(unittest.TestCase):
    def test_fields_and_eof(self):
        raw=struct.pack('<HI',5,2)+record(0)+record(1)
        a,b=list(fields(raw)); self.assertEqual(a,(0,12,'tiles.rttex',123,7,9,'audio/mp3/theme.mp3',456,400,6));self.assertEqual(b[-1],6+len(record(0)))
        for bad in (raw+b'x',raw[:-1],struct.pack('<HI',5,1)+record(2)):
            with self.assertRaises(ValueError): list(fields(bad))

if __name__ == '__main__': unittest.main()
