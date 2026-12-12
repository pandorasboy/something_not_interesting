import struct, unittest
from audit_shaders import parse_shader

class ShaderTest(unittest.TestCase):
    def fixture(self):
        source=b'void main() {}\n'
        return b'VSH\x05'+struct.pack('<IH',123,1)+b'\x01u'+struct.pack('<BBHH',2,1,0,1)+struct.pack('<I',len(source))+source+b'\0'
    def test_fields(self):
        stage,h,u,s=parse_shader(self.fixture())
        self.assertEqual((stage,h,u,s),('vertex',123,[('u',2,1,0,1)],b'void main() {}\n'))
    def test_truncated(self):
        b=self.fixture()
        for i in range(len(b)):
            with self.subTest(i=i),self.assertRaises(ValueError):parse_shader(b[:i])
    def test_malformed(self):
        b=self.fixture()
        for bad in (b'VSH\x06'+b[4:],b+b'x',b[:-1]+b'x',b[:10]+b'\xff'+b[11:]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):parse_shader(bad)
