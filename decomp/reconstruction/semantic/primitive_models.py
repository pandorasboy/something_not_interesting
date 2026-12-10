#!/usr/bin/env python3
"""Independent integer vector dot and single-threaded atomic word semantics.

Only exact original ELF bodies matching the pinned leaf manifest are used.
The native return register is compared as a raw word; no ABI or signed C++
overflow behavior is inferred. Atomic exchange does not model ownership,
object validity, contention, or synchronization with other threads.
"""
import argparse,csv,hashlib,json,pathlib,re,sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
SHA=lift.SHA
CATALOG=16445621643
ATOMIC=(("sub",32,32,16,64),("store",0,32,8,64),("store",1,32,0,64),
        ("load",1,32,0,64),("load",0,32,8,64),("acquireload",2,0,0,64,64,True),
        ("exclusive_store",3,0,1,64),("comparebranch",3,0,-2,32,True),("move",0,2,0,64),
        ("add",32,32,16,64),("return",0,0,0,64))
TYPES={"unsigned char":(8,0),"char":(8,0),"unsigned short":(16,0),"short":(16,1),"unsigned int":(32,0),"int":(32,0)}
# Patterns derive from exact native decoded bodies, with separate signed
# first-product and zero-extended low-half SIMD product paths.
DOT={
(8,2,0):"39400008,39400029,3940040a,3940042b,1b087d28,1b0a2160,d65f03c0",
(8,3,0):"39400008,39400029,3940040a,3940042b,3940080c,3940082d,1b087d28,1b0a2168,1b0c21a0,d65f03c0",
(8,4,0):"39400008,39400029,3940040a,3940042b,3940080c,3940082d,39400c0e,39400c2f,1b087d28,1b0a2168,1b0c21a8,1b0e21e0,d65f03c0",
(16,2,0):"79400008,79400029,7940040a,7940042b,1e270100,1e270121,4e0c1d40,4e0c1d61,0ea09c20,0e0c3c08,1e260009,12003d08,0b292100,d65f03c0",
(16,3,0):"7940040a,7940042b,7940080c,7940082d,79400008,79400029,1e270140,1e270161,4e0c1d80,4e0c1da1,0ea09c20,1b087d28,1e26000a,0e0c3c09,0b2a2108,0b292100,d65f03c0",
(16,4,0):"7940080b,7940082c,79400c0e,79400c2f,79400008,79400029,7940040a,7940042d,1e270160,1e270181,4e0c1dc0,4e0c1de1,1b087d28,0ea09c20,1b0a21a8,1e26000a,0e0c3c09,0b2a2108,0b292100,d65f03c0",
(32,2,0):"29402408,29402c2a,1b087d48,1b092160,d65f03c0",
(32,3,0):"29402408,29402c2a,b940080c,b940082d,1b087d48,1b092168,1b0c21a0,d65f03c0",
(32,4,0):"29402408,29402c2a,2941340c,29413c2e,1b087d48,1b092168,1b0c21c8,1b0d21e0,d65f03c0",
}
DOT[16,2,1]=DOT[16,2,0]
DOT[16,3,1]=DOT[16,3,0].replace("79400008,79400029","79c00008,79c00029")
DOT[16,4,1]=DOT[16,4,0].replace("79400008,79400029,7940040a,7940042d","79c00008,79c00029,79c0040a,79c0042d")
CASES=16
VALUES=(0,1,2,0xff,0x100,0x7fff,0x8000,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff,0xaaaaaaaa,0x55555555,0xdeadbeef,0x12345678)
WORDS=(0,1,0x8000000000000000,0xffffffffffffffff,0x123456789abcdef0,0x5555555555555555,0xaaaaaaaaaaaaaaaa,0x00000000ffffffff)

def classify(name,row):
    if " ubiservices::Atomic::exchange<" in name and tuple(map(tuple,row["ops"]))==ATOMIC:
        return "exchange",64,1,0
    m=re.match(r"^CL_Vec([234])<([^>]+)>::(dot|dot3|dot4)\(",name)
    if m and m[2] in TYPES:
        width,signed=TYPES[m[2]]
        lanes=int(m[3][-1]) if m[3]!="dot" else int(m[1])
        if (width,lanes,signed) in DOT and ",".join(row["words"])==DOT[width,lanes,signed]:
            return "dot",width,lanes,signed
    return None

def case(row,spec,seed):
    kind,width,lanes,signed=spec
    code=0x10000;a=0x20080;b=0x30080;sp=0x70800;stop=0x40000
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (code,a&-4096,b&-4096,sp&-4096,stop):u.mem_map(address,4096)
    u.mem_write(code,raw)
    if kind=="exchange":
        left=[WORDS[seed%8],0,0,0];right=[WORDS[(seed*3+seed//8)%8],0,0,0]
        u.mem_write(a,left[0].to_bytes(8,"little"))
        x1=right[0]
        allowed_read=set(range(a,a+8))|set(range(sp-16,sp))
        allowed_write=set(range(a,a+8))|set(range(sp-16,sp))
    else:
        mask=(1<<width)-1
        left=[VALUES[(seed+i*3)%16]&mask for i in range(4)]
        right=[VALUES[(seed*5+i*7+1)%16]&mask for i in range(4)]
        if seed==14:left=right=[mask]*4
        if seed==15:left=right=[1<<(width-1)]*4
        for at,values in ((a,left),(b,right)):
            u.mem_write(at,b"".join(x.to_bytes(width//8,"little") for x in values))
        x1=b
        allowed_read=set(range(a,a+lanes*width//8))|set(range(b,b+lanes*width//8))
        allowed_write=set()
    for reg,val in ((ac.UC_ARM64_REG_X0,a),(ac.UC_ARM64_REG_X1,x1),(ac.UC_ARM64_REG_SP,sp),(ac.UC_ARM64_REG_X30,stop),(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)):
        u.reg_write(reg,val)
    reads=set();writes=set();trace=[];bad=[]
    def access(uc,kind,at,size,value,_):
        span=set(range(at,at+size))
        allowed=allowed_write if kind==UC_MEM_WRITE else allowed_read
        if not span<=allowed:bad.append((kind,at,size));uc.emu_stop();return
        (writes if kind==UC_MEM_WRITE else reads).update(span)
    def instruction(uc,at,size,_):
        if at<code or at>=code+len(raw):bad.append(("code",at,size));uc.emu_stop()
        trace.append(at)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,instruction)
    u.emu_start(code,stop,count=128)
    assert not bad and reads==allowed_read and writes==allowed_write,(hex(row["va"]),seed,bad,reads^allowed_read,writes^allowed_write)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp and u.reg_read(ac.UC_ARM64_REG_X30)==stop
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed&1)*0xf0000000
    result=u.reg_read(ac.UC_ARM64_REG_X0)
    stored=int.from_bytes(u.mem_read(a,8),"little") if kind=="exchange" else 0
    if kind=="exchange":
        assert bytes(u.mem_read(sp-16,16))==right[0].to_bytes(8,"little")+a.to_bytes(8,"little")
    else:assert result<1<<32
    return [row["va"],seed,0 if kind=="dot" else 1,width,lanes,signed,*left,*right,result,stored,len(trace)]

def main(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==SHA and summary["unique_modeled_dynamic_starts"]==17188
    report=json.loads((a.leaf/"coverage.json").read_text())
    assert report["elf_sha256"]==SHA
    rows=json.loads((a.leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((a.leaf/"native-oracle-functions.json").read_text())}
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    a.out.mkdir()
    evidence=[];total=0
    with (a.out/"primitive-fixtures.txt").open("w") as out:
        out.write("gt403-primitives-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"];n=native.get(va)
            if not n or n["defined_symbol"]!="1" or n["semantic_model"] or oracle.get(va)!=2:continue
            spec=classify(n["name"],row)
            if spec is None:continue
            assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3]
            raw=data[off:off+row["size"]]
            assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            decoded,reason=lift.decode_body([int(w,16) for w in row["words"]])
            assert reason is None and [list(o) for o in decoded]==row["ops"]
            for seed in range(CASES):
                values=case(row,spec,seed)
                out.write(" ".join(f"{v:x}" for v in values)+"\n");total+=1
            evidence.append(dict(va=va,name=n["name"],model="PrimitiveModel::"+spec[0],width=spec[1],lanes=spec[2],signed_first=spec[3],body_sha256=hashlib.sha256(raw).hexdigest(),native_cases=CASES))
    assert evidence and total==len(evidence)*CASES
    (a.out/"primitive-evidence.json").write_text(json.dumps(dict(elf_sha256=SHA,source_catalog_artifact=CATALOG,models=evidence,native_cases=total),indent=2)+"\n")
    print(json.dumps(dict(models=len(evidence),native_cases=total,dot=sum(r["model"].endswith("dot") for r in evidence),exchange=sum(r["model"].endswith("exchange") for r in evidence)),indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    main(p.parse_args())
