#!/usr/bin/env python3
"""Exact image-relative address and bounded scalar reference contracts.

Only nonexecuting allocated sections, exact defined object relocations, and
original immutable bytes or explicit synthetic object values are admitted.
A returned address is opaque. No pointer invocation, live image mutation,
object lifetime, string contents, or interposition behavior is asserted.
"""
import argparse,collections,csv,hashlib,json,pathlib,sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as pm
lift=pm.lift
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"elf_data"))
from elf_image import Image
CATALOG=16445621643
CASES=4
RET=("return",0,0,0,64)
PREFIX="ImageReferenceModel::"
MASK=(1<<64)-1

def data_section(image,va,size):
    seg=image.segment(va,size);i=image.section(va,size)
    if i is None or seg is None or not seg[4]&4:return None
    s=image.sections[i]
    if not s[2]&2 or s[2]&4:return None
    return dict(index=i,name=image.names[i],start=s[3],size=s[5],flags=s[2])

def relocation(image,slot):
    if slot%8 or image.file_bytes(slot,8) is None:return None
    rels=image.reloc_by_offset.get(slot,[])
    if len(rels)!=1:return None
    r=rels[0]
    if r.kind!=1025 or not r.symbol or r.addend:return None
    sym=image.symbols[r.symbol];va=sym["va"];size=sym["size"]
    if sym["info"]&15!=1 or not 0<sym["section"]<len(image.sections) or not size:return None
    sec=data_section(image,va,size)
    if sec is None or sec["index"]!=sym["section"]:return None
    return dict(slot_va=slot,target_va=va,size=size,symbol_index=r.symbol,symbol=sym["name"],kind=r.kind,addend=r.addend,encoding=r.encoding,section=sec)

def classify(image,row):
    ops=list(map(tuple,row["ops"]))
    if len(ops) not in (2,3,4,5) or ops[-1]!=RET:return None
    op=ops[0]
    if len(op)!=6 or op[0]!="pcaddr" or op[1] not in (0,8) or op[2]!=0 or op[4]!=64:return None
    reg=op[1];va=row["va"];at=((va&~4095) if op[5] else va)+op[3]
    body=ops[1:-1]
    if body and len(body[0])==5 and body[0][:3]==("add",reg,reg) and body[0][4]==64:
        at+=body.pop(0)[3]
    binding=None
    if body and len(body[0])==5 and body[0][:3]==("load",reg,reg) and body[0][4]==64:
        slot=at+body[0][3]
        binding=relocation(image,slot)
        if binding is not None:
            at=binding["target_va"];body.pop(0)
    if not body:
        if reg!=0:return None
        sec=data_section(image,at,1)
        if sec is None:return None
        return dict(family="relocated_object_address" if binding else "static_data_address",target=at,width=64,vector=False,binding=binding,section=sec,immutable_value=None,scratch=reg)
    if len(body)!=1:return None
    op=body[0]
    vector=False
    if len(op)==5 and op[:3]==("load",0,reg) and op[4] in (8,16,32,64):
        offset,width=op[3:5]
    elif len(op)==10 and op[:3]==("v_mem",0,reg) and op[4] in (32,64) and op[5:]==(True,0,-1,0,0):
        offset,width=op[3:5];vector=True
    else:return None
    if offset<0:return None
    size=width//8;target=at+offset
    sec=data_section(image,target,size)
    if sec is None or target%size:return None
    if binding is not None and offset+size>binding["size"]:return None
    raw=image.immutable(target,size)
    if raw is not None:
        family="immutable_scalar";value=int.from_bytes(raw,"little")
    else:
        # No guessed writable static addresses or unproved field extents.
        if binding is None or image.overlaps_reloc(target,size) or not sec["flags"]&1 or not image.segment(target,size)[4]&2:return None
        family="conditional_object_scalar";value=None
    return dict(family=family,target=target,width=width,vector=vector,binding=binding,section=sec,immutable_value=value,scratch=reg)

def fixture(row,spec,seed):
    bias=0x40000000+((seed&1)<<32)
    root=bias+row["va"];stop=0x10000
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    mode={"static_data_address":0,"relocated_object_address":1,"immutable_scalar":2,"conditional_object_scalar":3}[spec["family"]]
    width=spec["width"];target=spec["target"];reg=spec["scratch"];binding=spec["binding"]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={stop}
    overlays={}
    if binding is not None:
        overlays[bias+binding["slot_va"]]=(bias+binding["target_va"]).to_bytes(8,"little")
    value=0
    if mode>=2:
        value=spec["immutable_value"] if mode==2 else pm.WORDS[(seed*3+1)%8]&((1<<width)-1)
        overlays[bias+target]=value.to_bytes(width//8,"little")
    for at,blob in [(root,raw),*overlays.items()]:
        pages.update(range(at&-4096,(at+len(blob)+4095)&-4096,4096))
    for p in pages:u.mem_map(p,4096)
    u.mem_write(root,raw)
    for at,blob in overlays.items():u.mem_write(at,blob)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vecs=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    initial=[pm.WORDS[(seed+i)%8] for i in range(30)]+[stop]
    vectors=[(pm.WORDS[(seed+i+1)%8]<<64)|pm.WORDS[(seed+i)%8] for i in range(32)]
    for r,x in zip(regs,initial):u.reg_write(r,x)
    for r,x in zip(vecs,vectors):u.reg_write(r,x)
    u.reg_write(ac.UC_ARM64_REG_SP,0x70800)
    u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    allowed={at+j for at,blob in overlays.items() for j in range(len(blob))}
    reads=set();trace=[];bad=[]
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size))
        if k==UC_MEM_WRITE or not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        reads.update(span)
    def step(uc,at,size,_):
        trace.append(at)
        if at!=root+4*(len(trace)-1) or size!=4:bad.append(("trace",at,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(root,stop,count=len(row["words"]))
    assert not bad and reads==allowed and len(trace)==len(row["words"]),(hex(row["va"]),seed,bad,reads^allowed)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==0x70800
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed&1)*0xf0000000 and u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    for i,r in enumerate(regs):
        if i not in (0,reg):assert u.reg_read(r)==initial[i]
    for i,r in enumerate(vecs):
        if i!=0 or not spec["vector"]:assert u.reg_read(r)==vectors[i]
    actual=u.reg_read(vecs[0] if spec["vector"] else regs[0])
    assert actual<=MASK
    return [row["va"],seed,mode,bias,target,width,int(spec["vector"]),value,actual]

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data);text,symbols=lift.read_elf(data)
    assert not image.textrel
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17188
    rows=json.loads((a.leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((a.leaf/"native-oracle-functions.json").read_text())}
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    used=set()
    for folder,file,count in ((a.primitive,"primitive-evidence.json",48),(a.family,"leaf-family-evidence.json",927),(a.scalar,"scalar-contract-evidence.json",1018)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        selected={r["va"] for r in report["models"]};assert len(selected)==count and not used&selected
        used.update(selected)
    a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"image-reference-fixtures.txt").open("w") as f:
        f.write("gt403-image-reference-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"];n=native.get(va)
            if va in used or not n or n["defined_symbol"]!="1" or n["semantic_model"] or not n["machine_lift"] or oracle.get(va)!=2:continue
            spec=classify(image,row)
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
    (a.out/"image-reference-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,excluded_artifacts=[16448340636,16450535382,16452570337],models=accepted,native_cases=total,rejected=rejected),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","primitive","family","scalar","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
