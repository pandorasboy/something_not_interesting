#!/usr/bin/env python3
"""Compile the pinned web-port decoder natively and compare RGBA bytes to audit_game."""
import argparse, hashlib, json, subprocess, tempfile, zipfile
from pathlib import Path
from audit_interface import ARCHIVE_SHA, decode_rttex, sha

BLOBS={
 'src/rendering/rttex.cpp':'dab6047d216bb58da71dd7c01f173e87f8b3547f',
 'src/core/inflate.cpp':'03ceba7a94b87214660e8dacb34b845f6a59ddf8',
 'include/rendering/rttex.hpp':'a7d87dd031dee16eedd6a69648dbae24b99a5327',
 'include/core/inflate.hpp':'276224c076fa9d2c5a30aa402cb83388555b49af',
 'include/core/error.hpp':'5b6720e46d045232d3b4cc790abd3414b7b51aa1',
}
DRIVER=r'''#include "rendering/rttex.hpp"
#include <iostream>
#include <iterator>
int main() {
    std::ios::sync_with_stdio(false);
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(std::cin)),{});
    auto result = gt::load_rttex(bytes);
    if (!result) { std::cerr << result.error().message; return 1; }
    auto& i=result.value();
    std::cout << i.width << ' ' << i.height << ' ' << i.original_width << ' ' << i.original_height << ' ' << i.has_alpha << '\n';
    std::cout.write(reinterpret_cast<const char*>(i.rgba.data()),i.rgba.size());
    return !std::cout;
}'''

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--web-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--cxx',default='c++');a=p.parse_args()
    if sha(a.archive.read_bytes())!=ARCHIVE_SHA: p.error('archive differs from pinned batch 003')
    root=a.web_root/'reconstructed'
    for path,want in BLOBS.items():
        b=(root/path).read_bytes();got=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
        if got!=want: raise ValueError('source blob mismatch '+path)
    failures=[];passed=0
    with tempfile.TemporaryDirectory() as tmp:
        main=Path(tmp)/'driver.cpp';main.write_text(DRIVER);exe=Path(tmp)/'driver'
        subprocess.run([a.cxx,'-std=c++20','-O2','-I',str(root/'include'),str(main),str(root/'src/rendering/rttex.cpp'),str(root/'src/core/inflate.cpp'),'-o',str(exe)],check=True)
        with zipfile.ZipFile(a.archive) as z:
            for info in sorted(z.infolist(),key=lambda i:i.filename):
                if info.is_dir() or not info.filename.endswith('.rttex'): continue
                b=z.read(info);w,h,ow,oh,c,_,digest=decode_rttex(b)
                result=subprocess.run([str(exe)],input=b,capture_output=True)
                header,_,pixels=result.stdout.partition(b'\n')
                if result.returncode or header!=f'{w} {h} {ow} {oh} {int(c==4)}'.encode() or len(pixels)!=w*h*4 or sha(pixels)!=digest:
                    failures.append({'path':info.filename,'error':result.stderr.decode(errors='replace'),'header':header.decode(errors='replace')})
                else: passed+=1
    report={'method':'native C++20 pinned web-port decoder versus independent Python zlib RGBA SHA-256','archive_sha256':ARCHIVE_SHA,'source_blobs':BLOBS,'compiler':subprocess.check_output([a.cxx,'--version'],text=True).splitlines()[0],'passed':passed,'failed':len(failures),'failures':failures,'browser_or_gpu_tested':False}
    a.report.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2));raise SystemExit(bool(failures))

if __name__=='__main__': main()
