#!/usr/bin/env python3
"""Exact one-instruction terminal breakpoint contracts; never execute a handler.

Unicorn delivers the synchronous BRK event at the faulting PC. All observable
general, SIMD and selected status registers must be preserved at that boundary.
No EL transition, handler, signal delivery, continuation or destruction claim.
"""
import argparse,csv,hashlib,json,pathlib,struct
import matrix_closure as mc
from fpsr_effect import GPRS,QREGS,SYS,read_state,MASK
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn import arm64_const as ac
ROOTS=(0x9dd420,0x9e66bc,0xa1844c,0xaa6168,0xaa919c,0xaaa3d4,0xabbb2c,0xabeff4,0xac19e8,0xad113c,0xb2bfd4,0xd96a7c,0xdbc930,0xf179f0,0x10a8218,0x113a340,0x121be2c,0x121bf30,0x1766ed0,)
CASES=16
CATALOG=16524919937
INSPECTION=16517756256
WORD=0xd4200020

def fixture(root,raw,seed):
    assert raw==struct.pack("<I",WORD)
    bias=0x40000000+((seed&1)<<32);pc=root+bias;stop=0x60000000+((seed&1)<<32)
    gprs=[(0x9e3779b97f4a7c15*(i+seed+1))&MASK for i in range(31)];gprs[30]=stop
    qs=[]
    for i in range(32):qs.extend(((0x1020304050607080*(i+seed+1))&MASK,(0xfedcba9876543210^(seed*313+i))&MASK))
    initial=gprs+qs+[0x300000,(seed%16)<<28,0,[0,0x1f,0x08000000,0x08000090][seed//4],pc]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(pc&-4096,4096)
    u.mem_write(pc,raw)
    for r,v in zip(GPRS,gprs):u.reg_write(r,v)
    for i,r in enumerate(QREGS):u.reg_write(r,qs[2*i]|qs[2*i+1]<<64)
    for r,v in zip(SYS,initial[-5:]):u.reg_write(r,v)
    assert read_state(u)==initial
    trace=[];interrupts=[];access=[]
    def on_code(uc,at,size,_):
        trace.append((at-bias,size))
        if at!=pc or size!=4:uc.emu_stop()
    def on_intr(uc,n,_):
        interrupts.append((n,uc.reg_read(ac.UC_ARM64_REG_PC)-bias))
        uc.emu_stop()
    def on_access(uc,k,at,size,value,_):
        access.append((k,at,size));uc.emu_stop()
    def on_invalid(uc,k,at,size,value,_):
        access.append((k,at,size));return False
    u.hook_add(UC_HOOK_CODE,on_code);u.hook_add(UC_HOOK_INTR,on_intr)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,on_access);u.hook_add(UC_HOOK_MEM_INVALID,on_invalid)
    u.emu_start(pc,stop,count=2)
    final=read_state(u)
    assert trace==[(root,4)] and not access,(root,seed,trace,access)
    # Unicorn 2.1.4 ARM64 EXCP_BKPT, not a guest architectural ESR value.
    assert interrupts==[(7,root)],(root,seed,interrupts)
    assert final==initial and bytes(u.mem_read(pc,4))==raw,(root,seed,final,initial)
    vals=[root,seed,WORD,1,1,*initial,*final]
    return vals,dict(seed=seed,bias=bias,trace=trace,interrupts=interrupts,reads=[],writes=[],initial=initial,final=final,outcome="terminal_breakpoint",immediate=1)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23579
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    ins=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text());assert ins["elf_sha256"]==mc.lift.SHA
    found={r["va"]:r for r in ins["roots"] if r["words"]==["d4200020"]};assert set(found)==set(ROOTS)
    a.out.mkdir();accepted=[]
    with (a.out/"terminal-break-fixtures.txt").open("w") as f:
        f.write("gt403-terminal-break-v1\n")
        for root in ROOTS:
            n=native[root];r=found[root]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={4} and root+4<=next_start.get(root,root+4) and text[3]<=root<root+4<=text[3]+text[5]
            raw=image.file_bytes(root,4);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            seg=image.segment(root,4);assert seg and not image.overlaps_reloc(root,4) and seg not in image.unknown_relocation_segments
            cases=[]
            for seed in range(CASES):
                vals,e=fixture(root,raw,seed);cases.append(e);f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="TerminalBreakModel::Execute",native_cases=CASES,case_evidence=cases))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        models=accepted,native_cases=len(accepted)*CASES,classification="terminal_breakpoint_exception_delivery_boundary",
        domain="BRK immediate 1, pre-handler architectural observation, FPCR=0, no return, no handler or destructor semantics")
    (a.out/"terminal-break-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"{len(accepted)} terminal BRK roots, {report['native_cases']} native full-state cases")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
