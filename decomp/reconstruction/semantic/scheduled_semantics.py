#!/usr/bin/env python3
"""Independent typed replay for scheduled switch roots."""
import argparse
import hashlib
import json
import pathlib
import struct
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import scheduled_switch as switch
from local_fp import lift
from elf_image import Image
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac

TARGETS={
    0xa04898:("origin_float",32,184,"3f34bbf91c2d251faadc1012f7e5175b13d0f3032fa27ed354838cdea46d96b1"),
    0xa04f5c:("origin_double",64,184,"5fd1d8ebc78340d3794d8926e4194d2c19af152a0aaa3d9e15a7c19f5a4e6db2"),
    0xa559dc:("alignment_offset",32,196,"f71b00572daae3edabbfcbcd8f7ff86e7adb7187b013f32151787f09185cc287"),
    0xb559fc:("short_root",32,52,"bb9ca7e9ed5c1f5aa90454b25ad5eac2fd5bc863d879643bcfdf54f4515311b4"),
    0xb55a30:("mature_root",32,92,"f9550156a257f47fca2b21d14de155ce4d6dcbbc1723d2a388da971eff0a1bfb"),
    0xbae618:("particle_aim",32,48,"ed3dfcfc7ecb293a5a35fc78b34038f51cad18605474d157aad267849fc51807"),
}
EXTRA=(0,0xffffffff,0x80000000,0x7fffffff)
FLOAT_OPS={"origin_float","origin_double","alignment_offset"}
def selectors(op,e):
    if op in FLOAT_OPS:return list(range(10))+[0xffffffff,0x80000000]
    start=(-e["selector_delta"])&0xffffffff
    result=list(range(start-1,start+e["limit"]+2))+list(EXTRA)
    if op=="mature_root":result.extend(range(9673,9680))
    assert len(result)==len(set(result))
    return result
def pairs(width):
    sign=1<<(width-1)
    exp=8 if width==32 else 11
    mant=width-exp-1
    maximum=(((1<<exp)-2)<<mant)|((1<<mant)-1)
    small=2<<mant
    fmt="<f" if width==32 else "<d"
    bits=lambda x:int.from_bytes(struct.pack(fmt,x),"little")
    v=[0,sign,bits(1.),bits(-1.),bits(.1),bits(-.1),bits(3.5),bits(-4.25),
       small,small|sign,maximum,maximum|sign,bits(11.),bits(-2.75),bits(1024.),bits(-4096.)]
    return [(x,v[(i*5+3)%16]) for i,x in enumerate(v)]

def native(va,code,e,op,width,selector,a,b,seed):
    bias=lift.CODE_BIAS+(seed<<32)
    root=bias+va;table=bias+e["table_va"];raw=bytes.fromhex(e["table_hex"])
    A=0x200100;OUT=0x220100;STOP=0x70000000
    n=width//8
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages=set()
    def put(at,data):
        for page in range(at&-4096,((at+len(data)-1)&-4096)+4096,4096):
            if page not in pages:u.mem_map(page,4096);pages.add(page)
        u.mem_write(at,data)
    put(root,code);put(table,raw)
    floating=op in FLOAT_OPS
    if floating:
        put(A,a.to_bytes(n,"little")+b.to_bytes(n,"little"))
        put(OUT-16,b"\x5a"*64)
        output=set(range(OUT,OUT+2*n));readable=set(range(A,A+2*n))
    else:output=set();readable=set()
    idx=(selector+e["selector_delta"])&0xffffffff
    table_reads=set(range(table+idx*e["element_bytes"],table+(idx+1)*e["element_bytes"])) if idx<=e["limit"] else set()
    trace=[];reads=set();writes=set();bad=[]
    def access(uc,kind,at,size,value,_):
        span=set(range(at,at+size))
        allowed=output if kind==UC_MEM_WRITE else readable|table_reads
        if not span<=allowed:bad.append((kind,at,size));uc.emu_stop();return
        (writes if kind==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if size!=4 or not root<=at<root+len(code) or at%4:
            bad.append(("pc",at,size));uc.emu_stop();return
        trace.append(at)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.reg_write(ac.UC_ARM64_REG_X0,A if op=="alignment_offset" else selector)
    u.reg_write(ac.UC_ARM64_REG_X1,selector if e["entry_index_register"]==1 else A)
    u.reg_write(ac.UC_ARM64_REG_X8,OUT);u.reg_write(ac.UC_ARM64_REG_X30,STOP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    u.emu_start(root,STOP,count=256)
    assert not bad and u.reg_read(ac.UC_ARM64_REG_PC)==STOP and writes==output and table_reads<=reads,(op,selector,a,b,bad)
    pc=root+4*e["instruction_index"]
    if idx<=e["limit"]:assert pc in trace and trace[trace.index(pc)+1]==bias+e["destinations"][idx]
    else:assert pc not in trace and bias+e["default_va"] in trace
    assert u.reg_read(ac.UC_ARM64_REG_FPSR)==0 and u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    if floating:
        get=lambda at:int.from_bytes(u.mem_read(at,n),"little")
        return get(OUT),get(OUT+n)
    value=u.reg_read(ac.UC_ARM64_REG_X0)
    assert value in (0,1)
    return value,0

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    report=json.loads((a.switch/"coverage.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["lifted"]==6 and report["native_cases_passed"]==1074
    assert (a.switch/"native-cpp-result.txt").read_text().strip()=="1074 direct native/compiled C++ fixture cases passed"
    manifest={r["va"]:r for r in json.loads((a.switch/"manifest.json").read_text())}
    assert set(manifest)==set(TARGETS)
    image=Image(data);text,symbols=lift.read_elf(data);decode=switch.decode_factory()
    a.out.mkdir()
    evidence=[];total=0
    with (a.out/"scheduled-semantics-fixtures.tsv").open("w") as f:
        f.write("elf_va\toperation\twidth\tselector\tpair\tinput_a\tinput_b\toutput_a\toutput_b\n")
        for va,(op,width,n,digest) in sorted(TARGETS.items()):
            assert {size for size,_ in symbols[va]}=={n}
            off=text[4]+va-text[3];code=data[off:off+n]
            assert hashlib.sha256(code).hexdigest()==digest
            decoded,why=decode(va,struct.unpack("<"+"I"*(n//4),code),image)
            assert why is None and decoded["switch_evidence"]==manifest[va]["switch_evidence"]
            e=decoded["switch_evidence"];ss=selectors(op,e);pp=pairs(width) if op in FLOAT_OPS else [(0,0)]
            for selector in ss:
                for k,(x,y) in enumerate(pp):
                    p,q=native(va,code,e,op,width,selector,x,y,(selector+k)&1)
                    f.write(f"{va:08x}\t{op}\t{width}\t{selector:x}\t{k}\t{x:x}\t{y:x}\t{p:x}\t{q:x}\n")
            count=len(ss)*len(pp);total+=count
            evidence.append(dict(elf_va=f"{va:08x}",semantic_model="ScheduledSwitchModel::"+op,extent_bytes=n,
                exact_words_sha256=digest,width=width,operation=op,native_cases=count,switch=e,selectors=ss,pairs_per_selector=len(pp)))
    assert total==1107
    (a.out/"scheduled-semantics-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    with (a.out/"semantic-addresses-candidate.tsv").open("w") as f:
        f.write("elf_va\tmodel\n")
        for r in evidence:f.write(f'{r["elf_va"]}\t{r["semantic_model"]}\n')
    (a.out/"scheduled-semantics-summary.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_switch_artifact=16415738865,
        candidate_functions=6,native_cases=total,machine_lift_coverage_credit=0,abi_claim=False,
        fp_domain="FPCR=0; finite normals and signed zeros; exact half without subnormal or inexact result"),indent=2)+"\n")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","switch","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
