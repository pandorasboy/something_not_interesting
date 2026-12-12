import tempfile, unittest, zipfile
from pathlib import Path
from asset_stage import scan, manifest, stage, digest

class TestStage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
    def archive(self, name, entries):
        path = self.root/name
        with zipfile.ZipFile(path,'w') as z:
            for p,b in entries: z.writestr(p,b)
        return path
    def test_exact_overlay(self):
        a = self.archive('a.zip',[('audio/Mixed.wav',b'original')])
        b = self.archive('b.zip',[('assets/game/a.rttex',b'other')])
        base = self.root/'base'; (base/'audio').mkdir(parents=True)
        (base/'audio/Mixed.wav').write_bytes(b'old'); (base/'items.dat').write_bytes(b'db')
        rows = scan([a,b]); out = self.root/'out'; stage([a,b],rows,out,base)
        self.assertEqual((out/'audio/Mixed.wav').read_bytes(),b'original')
        self.assertEqual((out/'items.dat').read_bytes(),b'db')
        self.assertEqual((base/'audio/Mixed.wav').read_bytes(),b'old')
        self.assertIn(digest(b'original').encode(),manifest(rows))
        with self.assertRaises(ValueError): stage([a,b],rows,out,base)
    def test_unsafe_and_conflict(self):
        for name in ('../escape','/absolute','a//b','a\\b','a/./b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                scan([self.archive('bad.zip',[(name,b'x')])])
        a = self.archive('a.zip',[('audio/a.wav',b'x')]); b = self.archive('b.zip',[('audio/a.wav',b'y')])
        with self.assertRaises(ValueError): scan([a,b])
        c = self.archive('c.zip',[('audio/A.wav',b'x')])
        with self.assertRaises(ValueError): scan([a,c])
        self.assertEqual(len(scan([a,a])),1)

if __name__ == '__main__': unittest.main()
