#!/usr/bin/env python3
"""Typed origin and texture-ratio models, independently executed native bytes."""
import argparse
import csv
import hashlib
import json
import pathlib
import struct
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import switch_batch as switch
from local_fp import calls,lift
from elf_image import Image
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac

TARGETS={
    0xa018a8:("origin_u8",8,172,"873aac703306353ce7eece9222962abaa470c3caffbd37ca60279aa74735c8e0"),
    0xa02104:("origin_char",8,172,"431fe6b149fd4e0b4acc053a53fcef0c7a1d2c470b8d04865af3e12a5ab2b01f"),
    0xa0297c:("origin_u16",16,172,"613d7d8654a39a8d367de76b4e639eee07e25ebd3bf65ef158a3f56895cd2f16"),
    0xa0322c:("origin_s16",16,180,"b730e70c3368c2de20bd94a7470e641434468d78ccb4e35448786930af7f7238"),
    0xa03a34:("origin_u32",32,184,"d4c1cf448962426d4afabb5d022dd27732154f4c3650bd06768f8c349f7a7f5d"),
    0xa04160:("origin_s32",32,188,"878974555f0f4e6da2745206323410db7c6e775f36dd973b60822a3f118abeb8"),
    0x16c86e4:("texture_ratio",16,188,"e6c6db7f21a30ddd3dd7000ba3b4f628b930f4a2d6ee678f8f59f99895b144e2"),
}
SELECTORS=tuple(range(10))+(0xffffffff,0x80000000)
def pairs(width):
    high=1<<(width-1);mask=(1<<width)-1
    return [(0,0),(1,3),(3,1),(mask,mask),(mask-1,mask-2),(high,high+1),(high+1,high),
            (high-1,high-2),(7,15),(16,32),(2,0),(0,2),(high+3,high+5),(5,high+7),(mask,1),(1,mask)]
def native(va,code,e,op,width,selector,a,b,alias,seed):
    bias=lift.CODE_BIAS+(seed<<32)
    root=bias+va;table=bias+e["table_va"];raw=bytes.fromhex(e["table_hex"])
    A=0x200100;B=0x210100;OUT=0x220100;STOP=0x70000000
    n=width//8
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mapped=set()
    def put(at,data):
        for p in range(at&-4096,((at+len(data)-1)&-4096)+4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,data)
    put(root,code);put(table,raw)
    put(A-16,b"\x5a"*64);put(B-16,b"\x5a"*64);put(OUT-16,b"\x5a"*64)
    ratio=op=="texture_ratio"
    if ratio:
        put(A,a.to_bytes(n,"little"))
        if not alias:put(B,b.to_bytes(n,"little"))
        ptr=B if not alias else A
        output=set(range(A,A+n))|set(range(ptr,ptr+n))
        readable=output.copy()
    else:
        put(A,a.to_bytes(n,"little")+b.to_bytes(n,"little"))
        ptr=B;output=set(range(OUT,OUT+2*n));readable=set(range(A,A+2*n))
    idx=(selector-1)&0xffffffff
    allowed_table=set(range(table+idx*e["element_bytes"],table+(idx+1)*e["element_bytes"])) if idx<=e["limit"] else set()
    trace=[];reads=set();writes=set();bad=[]
    def access(uc,kind,at,size,value,_):
        span=set(range(at,at+size))
        allowed=output if kind==UC_MEM_WRITE else readable|allowed_table
        if not span<=allowed:
            bad.append((kind,at,size));uc.emu_stop();return
        (writes if kind==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if size!=4 or not root<=at<root+len(code) or at%4:
            bad.append(("pc",at,size));uc.emu_stop();return
        trace.append(at)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    u.reg_write(ac.UC_ARM64_REG_X0,selector)
    u.reg_write(ac.UC_ARM64_REG_X1,A)
    u.reg_write(ac.UC_ARM64_REG_X2,ptr)
    u.reg_write(ac.UC_ARM64_REG_X8,OUT)
    u.reg_write(ac.UC_ARM64_REG_X30,STOP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    u.emu_start(root,STOP,count=256)
    assert not bad and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and writes==output and allowed_table<=reads,(op,selector,a,b,alias,bad)
    pc=root+4*e["instruction_index"]
    if idx<=e["limit"]:assert pc in trace and trace[trace.index(pc)+1]==bias+e["destinations"][idx]
    else:assert pc not in trace and bias+e["default_va"] in trace
    assert u.reg_read(ac.UC_ARM64_REG_FPSR)==0 and u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    get=lambda at:int.from_bytes(u.mem_read(at,n),"little")
    return (get(A),get(ptr)) if ratio else (get(OUT),get(OUT+n))

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    report=json.loads((a.switch/"coverage.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["lifted"]==7 and report["native_cases_passed"]==120
    assert (a.switch/"native-cpp-result.txt").read_text().strip()=="120 direct native/compiled C++ fixture cases passed"
    manifest={r["va"]:r for r in json.loads((a.switch/"manifest.json").read_text())}
    assert set(manifest)==set(TARGETS)
    image=Image(data);text,symbols=lift.read_elf(data)
    a.out.mkdir()
    evidence=[]
    with (a.out/"origin-ratio-fixtures.tsv").open("w") as f:
        f.write("elf_va\toperation\twidth\tselector\tpair\talias\tinput_a\tinput_b\toutput_a\toutput_b\n")
        for va,(op,width,n,digest) in sorted(TARGETS.items()):
            assert {size for size,_ in symbols[va]}=={n}
            off=text[4]+va-text[3];code=data[off:off+n]
            assert hashlib.sha256(code).hexdigest()==digest
            decoded,why=switch.decode_switch(va,struct.unpack("<"+"I"*(n//4),code),image)
            assert why is None and decoded["switch_evidence"]==manifest[va]["switch_evidence"]
            e=decoded["switch_evidence"]
            for selector in SELECTORS:
                for k,(x,y) in enumerate(pairs(width)):
                    alias=op=="texture_ratio" and k%2==1
                    if alias:y=x
                    p,q=native(va,code,e,op,width,selector,x,y,alias,k%2)
                    f.write(f"{va:08x}\t{op}\t{width}\t{selector:x}\t{k}\t{int(alias)}\t{x:x}\t{y:x}\t{p:x}\t{q:x}\n")
            evidence.append(dict(elf_va=f"{va:08x}",semantic_model="OriginRatioModel::"+op,extent_bytes=n,
                exact_words_sha256=digest,width=width,operation=op,native_cases=192,switch=e))
    (a.out/"origin-ratio-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    with (a.out/"semantic-addresses-candidate.tsv").open("w") as f:
        f.write("elf_va\tmodel\n")
        for r in evidence:f.write(f'{r["elf_va"]}\t{r["semantic_model"]}\n')
    (a.out/"origin-ratio-summary.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_switch_artifact=16414294376,
        candidate_functions=7,native_cases=1344,selectors=list(SELECTORS),pairs_per_selector=16,
        machine_lift_coverage_credit=0,abi_claim=False,texture_ratio_aliasing="identical or disjoint 16-bit storage"),indent=2)+"\n")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","switch","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
