#!/usr/bin/env python3
"""Independent nullable scalar and opaque word comparison contracts.

Only exact field-read/compare/select and null-guard templates. No pointer
dereference beyond explicitly seeded fields, ownership or real object ABI.
"""
import argparse,collections,csv,hashlib,json,pathlib
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as pm
lift=pm.lift
CATALOG=16445621643
CASES=16
PREFIX="RelationalQueryModel::"
RET=("return",0,0,0,64)
P1=[("sub",32,32,16,64),("store",0,32,8,64)]
P2=P1+[("store",1,32,0,64)]
P3=[("sub",32,32,32,64),("store",0,32,24,64),("store",1,32,16,64),("store",2,32,8,64)]
E1=[("add",32,32,16,64),RET]
E3=[("add",32,32,32,64),RET]
BIT=("bitfield",0,0,0,32,7,False)
CMP0=("flagreg",31,0,31,64,"sub",0,0)
MASK=(1<<64)-1
PAIRS=((0,0),(0,1),(1,0),(1,1),(MASK,0),(0,MASK),(MASK,MASK),
       (0x8000000000000000,0x7fffffffffffffff),(0x7fffffffffffffff,0x8000000000000000),
       (0x80000000,0x7fffffff),(0x7fffffff,0x80000000),(0xffffffff,0),
       (0,0xffffffff),(0x123456789abcdef0,0x123456789abcdef0),(2,3),(3,2))
def L(rd,rn,off,width=64):return ("load",rd,rn,off,width)
def arg(i):return (0,i,0,64)
def field(i,off=0,width=64):return (1,i,off,width)
def literal(x):return (2,0,x,64)
def is_select(o):return len(o)==7 and o[:5]==("select",0,31,31,32) and 0<=o[5]<14 and o[6]==1
def is_field(o,rd,rn):
    return len(o)==5 and o[:3]==("load",rd,rn) and o[4] in (8,16,32,64) and 0<=o[3]<=16384 and o[3]%(o[4]//8)==0
def spec(kind,frame,spills,reloads,left,right,width,cond=0,field_width=64,fallback=0):
    return dict(family=kind,frame=frame,spills=spills,reloads=reloads,left=left,right=right,width=width,cond=cond,field_width=field_width,fallback=fallback)
def classify(row):
    ops=list(map(tuple,row["ops"]))
    if ops[-1]!=RET:return None
    # Null-guarded getter: both exact branch orderings, optional terminal NOP.
    if ops[:3]==P1+[L(0,32,8)] and ops[3:4]==[CMP0] and ops[-2:]==E1:
        body=ops[4:-2]
        if body[-1:]==[("nop",0,0,0,64)]:body=body[:-1]
        if len(body)==5:
            br,c,j,reload,f=body
            if br==("flagbranch",0,0,3,64,1) and c[:3]==("const",0,0) and c[4] in (32,64) and j==("branch",0,0,3,64) and reload==L(0,32,8) and is_field(f,0,0):
                return spec("nullable_field",16,[(0,8)],[(0,8)],arg(0),field(0,f[3],f[4]),64,field_width=f[4],fallback=c[3]&((1<<c[4])-1))
            br,reload,f,j,c=body
            if br==("flagbranch",0,0,4,64,0) and reload==L(0,32,8) and is_field(f,0,0) and j==("branch",0,0,2,64) and c[:3]==("const",0,0) and c[4] in (32,64):
                return spec("nullable_field",16,[(0,8)],[(0,8)],arg(0),field(0,f[3],f[4]),64,field_width=f[4],fallback=c[3]&((1<<c[4])-1))
    # Exact wrapper equality/order templates, preserving the native CMP
    # operand ordering (the select instruction yields inverted condition).
    for pro,epi,frame,spills,loads,left,right in (
        (P2,E1,16,[(0,8),(1,0)],[L(0,32,8),L(1,0,0),L(0,32,0),L(0,0,0)],field(0),field(1)),
        (P2,E1,16,[(0,8),(1,0)],[L(0,32,8),L(1,0,0),L(0,32,0)],field(0),arg(1)),
        (P3,E3,32,[(0,24),(1,16),(2,8)],[L(0,32,16),L(1,0,0),L(0,32,8),L(0,0,0)],field(1),field(2))):
        if ops[:len(pro)]!=pro or ops[-2:]!=epi:continue
        body=ops[len(pro):-2]
        if len(body)==len(loads)+3 and body[:len(loads)]==loads and body[-3]==("flagreg",31,1,0,64,"sub",0,0) and is_select(body[-2]) and body[-1]==BIT:
            return spec("word_relation",frame,spills,[(o[1],o[3]) for o in loads if o[2]==32],left,right,64,body[-2][5])
    # Spilled scalar or single field predicate.
    if ops[:3]==P1+[L(0,32,8)] and ops[-2:]==E1:
        body=ops[3:-2]
        left=arg(0)
        if body and is_field(body[0],0,0):
            f=body.pop(0);left=field(0,f[3],f[4])
        if len(body)==3 and len(body[0])==8 and body[0][:4]==("flagreg",31,0,31) and body[0][4] in (32,64) and body[0][5:]==("sub",0,0) and is_select(body[1]) and body[2]==BIT:
            return spec("word_relation",16,[(0,8)],[(0,8)],left,literal(0),body[0][4],body[1][5])
    # Direct field or argument comparison to an immediate, no stack frame.
    if len(ops) in (3,4):
        body=ops[:-1];left=arg(0);reg=0
        if len(body)==3:
            if not is_field(body[0],8,0):return None
            f=body.pop(0);left=field(0,f[3],f[4]);reg=8
        if len(body)==2 and len(body[0])==6 and body[0][:3]==("flagimm",31,reg) and body[0][4] in (32,64) and body[0][5]=="sub" and is_select(body[1]):
            return spec("word_relation",0,[],[],left,literal(body[0][3]),body[0][4],body[1][5])
    return None

def subtract_flags(a,b,width):
    mask=(1<<width)-1;sign=1<<(width-1);a&=mask;b&=mask
    d=(a-b)&mask
    return (8 if d&sign else 0)|(4 if d==0 else 0)|(2 if a>=b else 0)|(1 if (a^b)&(a^d)&sign else 0)

def fixture(row,s,seed):
    code=0x10000;stop=0x40000;sp=0x70800;bias=((seed//2)&1)<<32
    args=[pm.WORDS[(seed+i)%8] for i in range(4)]
    fields={}
    def assign(op,value):
        mode,i,off,width=op
        if mode==2:return off
        if mode==0:args[i]=value;return value
        if i not in fields:fields[i]={}
        val=value&((1<<width)-1);fields[i][off]=(width,val)
        args[i]=0x20080+bias+i*0x10000
        return val
    nullable=s["family"]=="nullable_field"
    if nullable:
        f=s["right"];value=assign(f,pm.WORDS[(seed//2)%8])
        if seed&1:args[0]=0;fields.clear()
        a,b=args[0],value
    else:
        x,y=PAIRS[seed]
        if s["right"][0]==2:
            y=s["right"][2];mask=(1<<s["width"])-1
            x=(0,1,y,(y-1)&mask,(y+1)&mask,mask,1<<(s["width"]-1),(1<<(s["width"]-1))-1)[seed//2]
        a=assign(s["left"],x);b=assign(s["right"],y)
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={code,stop,sp&-4096};overlay={}
    for i,fs in fields.items():
        for off,(width,val) in fs.items():
            at=args[i]+off;blob=val.to_bytes(width//8,"little")
            overlay[at]=blob;pages.update(range(at&-4096,(at+len(blob)+4095)&-4096,4096))
    for page in pages:u.mem_map(page,4096)
    u.mem_write(code,raw)
    for at,blob in overlay.items():u.mem_write(at,blob)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=args+[pm.WORDS[(seed+i)%8] for i in range(4,30)]+[stop]
    for r,v in zip(regs,initial):u.reg_write(r,v)
    u.reg_write(ac.UC_ARM64_REG_SP,sp);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    expected_reads={at+j for at,blob in overlay.items() for j in range(len(blob))}
    expected_reads.update(sp-s["frame"]+off+j for _,off in s["reloads"] for j in range(8))
    expected_writes={sp-s["frame"]+off+j for _,off in s["spills"] for j in range(8)}
    reads=set();writes=set();trace=[];bad=[]
    def access(uc,k,at,size,value,_):
        span=set(range(at,at+size));allowed=expected_writes if k==UC_MEM_WRITE else expected_reads
        if not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        trace.append(at)
        if not code<=at<code+len(raw) or size!=4:bad.append(("trace",at,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(code,stop,count=64)
    assert not bad and reads==expected_reads and writes==expected_writes,(hex(row["va"]),seed,bad,reads^expected_reads,writes^expected_writes)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp and u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    for i,r in enumerate(regs):
        if i not in (0,1,8):assert u.reg_read(r)==initial[i]
    for i,off in s["spills"]:assert int.from_bytes(u.mem_read(sp-s["frame"]+off,8),"little")==args[i]
    flags=(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15
    assert flags==subtract_flags(a,0 if nullable else b,s["width"])
    return [row["va"],seed,int(nullable),s["cond"],s["width"],a,b,s["field_width"],s["fallback"],u.reg_read(regs[0]),flags]

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17188
    rows=json.loads((a.leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((a.leaf/"native-oracle-functions.json").read_text())}
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    used=set()
    for folder,file,count in ((a.primitive,"primitive-evidence.json",48),(a.family,"leaf-family-evidence.json",927),(a.scalar,"scalar-contract-evidence.json",1018),(a.image,"image-reference-evidence.json",378)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        selected={r["va"] for r in report["models"]};assert len(selected)==count and not used&selected
        used.update(selected)
    a.out.mkdir();accepted=[];rejected=[];total=0
    with (a.out/"relational-query-fixtures.txt").open("w") as f:
        f.write("gt403-relational-query-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"];n=native.get(va)
            if va in used or not n or n["defined_symbol"]!="1" or n["semantic_model"] or not n["machine_lift"] or oracle.get(va)!=2:continue
            s=classify(row)
            if s is None:continue
            assert va in symbols and {v for v,_ in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3];raw=data[off:off+row["size"]]
            assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            decoded,why=lift.decode_body([int(w,16) for w in row["words"]]);assert why is None and [list(o) for o in decoded]==row["ops"]
            try:cases=[fixture(row,s,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,reason=type(error).__name__,diagnostic=str(error)));continue
            for case in cases:f.write(" ".join(f"{v:x}" for v in case)+"\n")
            accepted.append(dict(va=va,name=n["name"],model=PREFIX+s["family"],spec=s,body_sha256=hashlib.sha256(raw).hexdigest(),native_cases=CASES))
            total+=len(cases)
    assert accepted and total==len(accepted)*CASES
    (a.out/"relational-query-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,excluded_artifacts=[16448340636,16450535382,16452570337,16451407198],models=accepted,native_cases=total,rejected=rejected),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","primitive","family","scalar","image","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
