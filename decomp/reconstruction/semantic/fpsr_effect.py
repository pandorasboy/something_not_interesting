#!/usr/bin/env python3
"""Full architectural state for the exact FPSR effect routine, default FPCR.
No terminal trap semantics, memory writes, imports, or arbitrary code reads.
"""
import argparse,csv,hashlib,json,pathlib,struct
import matrix_closure as mc
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,UC_MEM_READ
from unicorn import arm64_const as ac
ROOT=0x17dfc6c
CASES=256
CATALOG=16523705501
INSPECTION=16517756256
MASK=(1<<64)-1
GPRS=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
QREGS=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
SYS=[ac.UC_ARM64_REG_SP,ac.UC_ARM64_REG_NZCV,ac.UC_ARM64_REG_FPCR,ac.UC_ARM64_REG_FPSR,ac.UC_ARM64_REG_PC]
SITES=(ROOT+0x28,ROOT+0x2c,ROOT+0x3c,ROOT+0x50)

def sha(b):return hashlib.sha256(b).hexdigest()
def literal_proof(image,raw,site,symbols):
    w,=struct.unpack_from("<I",raw,site-ROOT)
    assert w&0xff000000==0x1c000000
    disp=(w>>5)&0x7ffff
    va=site+4*(disp if disp<0x40000 else disp-0x80000)
    assert va%4==0 and va>=ROOT+len(raw)
    assert not any(start<va+4 and va<start+size for start,aliases in symbols.items() for size,_ in aliases if size)
    assert not any(va<=start<va+4 for start in symbols)
    seg=image.segment(va,4);sec=image.section(va,4)
    assert seg is not None and seg[4]&5==5 and not seg[4]&2 and va+4<=seg[1]
    assert sec is not None and image.sections[sec][2]&6==6 and not image.sections[sec][2]&1
    assert not image.textrel and seg not in image.unknown_relocation_segments and not image.overlaps_reloc(va,4)
    blob=image.file_bytes(va,4);assert blob is not None and len(blob)==4
    bits=int.from_bytes(blob,"little")
    assert 0<(bits>>23)&255<255 # all literal operands are finite normal.
    return dict(site=site,word=f"{w:08x}",va=va,size=4,bytes=blob.hex(),section=image.names[sec],segment=seg,classification="exact_executed_root_scalar_literal")
def derive(image,text,symbols):
    size,=set(n for n,_ in symbols[ROOT]);assert size==96
    assert text[3]<=ROOT<ROOT+size<=text[3]+text[5]
    assert not any(ROOT<v<ROOT+size for v in symbols)
    raw=image.file_bytes(ROOT,size)
    assert sha(raw)=="4ce1d0ba4093fbeaa323fcf392eeab41830384b193844eb47d17b323d3b596ea"
    literals=[literal_proof(image,raw,s,symbols) for s in SITES]
    assert [p["va"] for p in literals]==[0x17dfcd0,0x17dfccc,0x17dfcd4,0x17dfccc]
    return raw,literals

def read_state(u):
    out=[u.reg_read(r) for r in GPRS]
    for r in QREGS:
        v=u.reg_read(r);out.extend((v&MASK,v>>64))
    return out+[u.reg_read(r) for r in SYS]

def fixture(raw,literals,seed):
    bias=0x40000000+((seed//32%2)<<32)
    root=bias+ROOT;stop=0x60000000+((seed//32%2)<<32)
    mask=seed%32
    regs=[(0x9e3779b97f4a7c15*(i+1+seed))&MASK for i in range(31)]
    regs[0]=(regs[0]&0xffffffff00000000)|0x80|mask
    regs[30]=stop
    qs=[]
    for i in range(32):qs.extend(((0x1020304050607080*(i+seed+1))&MASK,(0xfedcba9876543210^(seed*313+i))&MASK))
    initial_fpsr=[0,0x1f,0x08000000,0x08000090][seed//64]
    initial=regs+qs+[0x300000,(seed%16)<<28,0,initial_fpsr,root]
    constants={p["va"]:bytes.fromhex(p["bytes"]) for p in literals}
    c=[int.from_bytes(constants[a],"little") for a in (0x17dfccc,0x17dfcd0,0x17dfcd4)]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def map_bytes(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    map_bytes(root,raw)
    for va,blob in constants.items():map_bytes(bias+va,blob)
    for r,v in zip(GPRS,regs):u.reg_write(r,v)
    for i,r in enumerate(QREGS):u.reg_write(r,qs[2*i]|qs[2*i+1]<<64)
    for r,v in zip(SYS,initial[-5:]):u.reg_write(r,v)
    assert read_state(u)==initial
    trace=[];reads=[];bad=[]
    expected_trace=[]
    expected_reads=[]
    for bit,(lo,hi) in enumerate(((0,4),(4,9),(9,14),(14,18),(18,23))):
        expected_trace.append(ROOT+4*lo)
        if mask>>bit&1:expected_trace.extend(ROOT+4*i for i in range(lo+1,hi))
    expected_trace.append(ROOT+92)
    if mask&4:expected_reads.extend([(ROOT+0x28,0x17dfcd0,4),(ROOT+0x2c,0x17dfccc,4)])
    if mask&8:expected_reads.append((ROOT+0x3c,0x17dfcd4,4))
    if mask&16:expected_reads.append((ROOT+0x50,0x17dfccc,4))
    def code(uc,at,size,_):
        if size!=4 or not root<=at<root+len(raw):
            bad.append(("code",at,size));uc.emu_stop();return
        trace.append(at-bias)
    def mem(uc,k,at,size,value,_):
        pc=uc.reg_read(ac.UC_ARM64_REG_PC)-bias
        rec=(pc,at-bias,size)
        if k!=UC_MEM_READ or rec not in expected_reads:
            bad.append(("memory",k,at,size,pc));uc.emu_stop();return
        reads.append(rec)
    def invalid(uc,k,at,size,value,_):
        bad.append(("invalid",k,at,size));return False
    u.hook_add(UC_HOOK_CODE,code)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.emu_start(root,stop,count=64)
    assert not bad and trace==expected_trace and reads==expected_reads,(seed,bad,trace,reads,expected_reads)
    final=read_state(u)
    assert final[2:31]==initial[2:31] and final[37:95]==initial[37:95]
    assert final[95:98]==initial[95:98] and final[99]==stop
    assert final[98]&initial_fpsr==initial_fpsr
    assert final[98]&~(initial_fpsr|31)==0
    if not mask:assert final[:-1]==initial[:-1]
    if not mask&16:assert final[0]==initial[0]
    if not mask&15:assert final[1]==initial[1]
    assert bytes(u.mem_read(root,len(raw)))==raw
    for va,blob in constants.items():assert bytes(u.mem_read(bias+va,4))==blob
    vals=[ROOT,seed,*c,*initial,*final]
    return vals,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=[],initial=initial,final=final)

def generate(a):
    data=a.elf.read_bytes();assert sha(data)==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data)
    raw,literals=derive(image,text,symbols)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23570
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    row=native[ROOT];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
    evidence=json.loads((a.inspection/"concrete-dispatch-evidence.json").read_text())
    assert evidence["elf_sha256"]==mc.lift.SHA
    rec=next(r for r in evidence["roots"] if r["va"]==ROOT)
    assert rec["name"]==row["name"] and rec["size"]==len(raw) and rec["body_sha256"]==sha(raw)
    assert rec["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
    a.out.mkdir();cases=[]
    with (a.out/"fpsr-effect-fixtures.txt").open("w") as f:
        f.write("gt403-fpsr-effect-v1\n")
        for seed in range(CASES):
            vals,e=fixture(raw,literals,seed);cases.append(e)
            f.write(" ".join(f"{v:x}" for v in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        root=rec,literals=literals,model="FpsrEffectModel::HandleExceptions",native_cases=CASES,
        domain="default FPCR, all 32 exception masks with ignored high bits, four initial FPSR patterns, two image biases, exact complete architectural state",cases=cases)
    (a.out/"fpsr-effect-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"1 original FPSR machine-effect root, {len(cases)} native full-state fixtures")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
