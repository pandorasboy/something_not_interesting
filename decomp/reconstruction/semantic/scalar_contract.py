#!/usr/bin/env python3
"""Independent scalar contracts: typed field reads/stores, return values.

Recognize only exact simple argument-spill prologues and explicit scalar
field effects. No generic instruction interpreter is used by the source
model. The observable output is bounded raw-register/memory state, not an
assertion of inferred C++ ABI, ownership, or runtime configuration.
"""
import argparse,collections,csv,hashlib,json,pathlib
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as pm
lift=pm.lift
CASES=8
CATALOG=16445621643
PREFIX="ScalarContractModel::"
RET=("return",0,0,0,64)
MASK=(1<<64)-1
# Return kinds: 0 literal, 1 argument, 2 field read, 3 field address.
# Stores are independent typed assignments, never invoked pointers.
def classify(row):
    ops=list(map(tuple,row["ops"]))
    if not ops or ops[-1]!=RET:return None
    body=ops[:-1]
    frame=0;spills={};reloads=[];core=[]
    if body and body[0][:3]==("sub",32,32) and len(body[0])==5 and body[0][4]==64:
        frame=body.pop(0)[3]
        if frame not in (16,32,48,64) or not body or body[-1]!=("add",32,32,frame,64):return None
        body.pop()
        while body and body[0][0]=="store" and body[0][2]==32:
            op=body.pop(0)
            if len(op)!=5:return None
            _,arg,_,off,width=op
            if arg>3 or width not in (8,16,32,64) or off<0 or off+width//8>frame or off%(width//8):return None
            span=set(range(off,off+width//8))
            if arg in spills or any(span&set(range(o,o+w//8)) for o,w in spills.values()):return None
            spills[arg]=(off,width)
        if not spills:return None
    restored={i:64 for i in range(4)}
    returned=None;fields=[];write=False
    for op in body:
        if len(op)!=5:return None
        kind,rd,rn,imm,width=op
        if kind=="load" and rn==32:
            if returned is not None or rd not in spills or spills[rd]!=(imm,width):return None
            restored[rd]=width;reloads.append((rd,imm,width));continue
        if returned is not None:return None
        if kind=="store" and rn==0 and rd in (1,2,3,31) and width in (8,16,32,64):
            if restored[0]!=64 or rd!=31 and restored[rd]<width:return None
            if not 0<=imm<=16384 or imm%(width//8) or len(fields)>=3:return None
            if any(imm<o+w//8 and o<imm+width//8 for o,w,_ in fields):return None
            fields.append((imm,width,rd));write=True
        elif kind=="load" and rd==rn==0 and not fields and width in (8,16,32,64) and restored[0]==64:
            if not 0<=imm<=16384 or imm%(width//8):return None
            fields.append((imm,width,0));returned=(2,width,0)
        elif kind=="add" and rd==rn==0 and width==64 and not fields and restored[0]==64 and 0<=imm<=16384:
            returned=(3,64,imm)
        elif kind=="const" and rd==0 and width in (32,64):
            returned=(0,width,imm)
        elif kind=="move" and rd==0 and width in (32,64) and rn in (0,1,2,3,31):
            if rn!=31 and restored[rn]<width:return None
            returned=(0,width,0) if rn==31 else (1,width,rn)
        else:return None
    if not returned:
        if not write or restored[0]!=64:return None
        returned=(1,64,0)
    # Do not count inert bodies or stack-only no-op effects.
    if not fields and returned==(1,64,0):return None
    family=("field_write_return" if write and returned!=(1,64,0) else "field_write" if write else
            ("literal_return","argument_return","field_read","field_address")[returned[0]])
    return dict(family=family,frame=frame,spills=sorted((r,o,w) for r,(o,w) in spills.items()),reloads=reloads,
                returned=returned,fields=fields,writes=write,restored=restored)

def fixture(row,spec,seed):
    code=0x10000;owner=0x20080+(seed&1)*0x100000000;sp=0x70800;stop=0x40000
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    args=[owner]+[pm.WORDS[(seed+3*i)%8] for i in (1,2,3)]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={code,owner&-4096,sp&-4096,stop}
    fields=spec["fields"]
    for off,width,_ in fields:
        pages.add((owner+off)&-4096)
        pages.add((owner+off+width//8-1)&-4096)
    for page in pages:u.mem_map(page,4096)
    u.mem_write(code,raw)
    before=[]
    for i,(off,width,src) in enumerate(fields):
        val=pm.WORDS[(seed+2*i+1)%8]&((1<<width)-1)
        u.mem_write(owner+off,val.to_bytes(width//8,"little"));before.append(val)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=args+[pm.WORDS[(seed+i)%8] for i in range(4,30)]+[stop]
    for reg,value in zip(regs,initial):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_SP,sp)
    u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    reads=set();written=set();trace=[];bad=[]
    expect_read={sp-spec["frame"]+off+j for _,off,width in spec["reloads"] for j in range(width//8)}
    expect_write={sp-spec["frame"]+off+j for _,off,width in spec["spills"] for j in range(width//8)}
    spans={owner+off+j for off,width,_ in fields for j in range(width//8)}
    if spec["writes"]:expect_write|=spans
    else:expect_read|=spans
    def access(uc,k,at,size,value,_):
        span=set(range(at,at+size))
        allowed=expect_write if k==UC_MEM_WRITE else expect_read
        if not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        (written if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        trace.append(at)
        if at!=code+4*(len(trace)-1) or size!=4:bad.append(("trace",at,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(code,stop,count=len(row["words"]))
    assert not bad and reads==expect_read and written==expect_write and len(trace)==len(row["words"]),(hex(row["va"]),seed,bad,reads^expect_read,written^expect_write)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed&1)*0xf0000000 and u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    for i in range(1,31):
        want=initial[i]&((1<<spec["restored"].get(i,64))-1)
        assert u.reg_read(regs[i])==want,(i,hex(want))
    for r,off,width in spec["spills"]:
        assert int.from_bytes(u.mem_read(sp-spec["frame"]+off,width//8),"little")==args[r]&((1<<width)-1)
    output=[row["va"],seed,*spec["returned"],int(spec["writes"]),len(fields),*args]
    for (off,width,src),val in zip(fields,before):
        actual=int.from_bytes(u.mem_read(owner+off,width//8),"little")
        output.extend((off,width,src,val,actual))
    output.append(u.reg_read(regs[0]))
    return output

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17188
    rows=json.loads((a.leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((a.leaf/"native-oracle-functions.json").read_text())}
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    used=set()
    for folder,file,count in ((a.primitive,"primitive-evidence.json",48),(a.family,"leaf-family-evidence.json",927)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        addresses={r["va"] for r in report["models"]}
        assert len(addresses)==count and not used&addresses
        used.update(addresses)
    a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"scalar-contract-fixtures.txt").open("w") as f:
        f.write("gt403-scalar-contract-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"];n=native.get(va)
            if va in used or not n or n["defined_symbol"]!="1" or n["semantic_model"] or not n["machine_lift"] or oracle.get(va)!=2:continue
            spec=classify(row)
            if spec is None:continue
            assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3];raw=data[off:off+row["size"]]
            assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            decoded,why=lift.decode_body([int(w,16) for w in row["words"]])
            assert why is None and [list(o) for o in decoded]==row["ops"]
            try:cases=[fixture(row,spec,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,reason=type(error).__name__,diagnostic=str(error)));continue
            for case in cases:f.write(" ".join(f"{v:x}" for v in case)+"\n")
            accepted.append(dict(va=va,name=n["name"],model=PREFIX+spec["family"],spec=spec,body_sha256=hashlib.sha256(raw).hexdigest(),native_cases=CASES))
            total+=len(cases)
    assert accepted and total==len(accepted)*CASES
    (a.out/"scalar-contract-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,excluded_artifacts=[16448340636,16450535382],models=accepted,native_cases=total,rejected=rejected),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","primitive","family","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
