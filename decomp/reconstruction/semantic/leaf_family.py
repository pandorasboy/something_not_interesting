#!/usr/bin/env python3
"""Independent typed field, iterator, allocator and atomic leaf contracts.

Exact original decoded patterns only. Address results are opaque integer
addresses, allocator bodies establish no object writes (not lifetime or
allocation), and exchange is strictly single-threaded. No object ABI inferred.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as primitives
lift=primitives.lift
CATALOG=16445621643
PREFIX="LeafFamilyModel::"
RET=("return",0,0,0,64)
P=(("sub",32,32,16,64),("store",0,32,8,64))
E=(("add",32,32,16,64),RET)
RELOAD=("load",0,32,8,64)
ARG=("store",1,32,0,64)
WORDS=primitives.WORDS
CASES=8

def classify(name,row):
    ops=tuple(map(tuple,row["ops"]))
    if " ubiservices::Atomic::exchange<" in name and ops==primitives.ATOMIC:
        return "exchange",0,64,16,2
    if name.startswith(("__gnu_cxx::new_allocator<","ubiservices::ContainerAllocator<","SIMPL_NS::EalStdAllocator<","std::allocator<")) and re.search(r"::(?:new_allocator|ContainerAllocator|EalStdAllocator|allocator)\(",name):
        if ops==(RET,):return "allocator_no_object_write",0,0,0,0
        if ops==P+E:return "allocator_no_object_write",0,0,16,1
        if ops==P+(ARG,)+E:return "allocator_no_object_write",0,0,16,2
    if name.startswith("std::_Iter_base<") and "::_S_base(" in name and ops==P+(RELOAD,)+E:
        return "iterator_identity",0,64,16,1
    if not name.startswith(("ubiservices::","std::","__gnu_cxx::","CL_","Avatar","L_","Game","World","Tile")):return None
    if not re.search(r"::(?:get|Get|is|Is)[A-Za-z0-9_]+\(\)(?: const)?$",name):return None
    frame=0
    if len(ops)==6 and ops[:3]==P+(RELOAD,) and ops[-2:]==E:
        op=ops[3];frame=16
    elif len(ops)==2 and ops[-1]==RET:op=ops[0]
    else:return None
    if len(op)!=5 or op[1:3]!=(0,0) or not 0<=op[3]<=16384:return None
    if op[0]=="add" and op[4]==64:return "field_address",op[3],64,frame,int(bool(frame))
    if op[0]=="load" and op[4] in (8,16,32,64) and op[3]%(op[4]//8)==0:return "field_value",op[3],op[4],frame,int(bool(frame))
    return None

def fixture(row,spec,seed):
    kind,offset,width,frame,spills=spec
    if kind=="exchange":
        values=primitives.case(row,("exchange",64,1,0),seed)
        # Atomic fixture uses the same independently checked opaque word domain.
        return (row["va"],seed,4,0,64,16,2,0x20080,values[6],values[10],values[-3],values[-2])
    code=0x10000;owner=0x20080+(seed&1)*0x100000000;sp=0x70800;stop=0x40000
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    pages={code,owner&-4096,sp&-4096,stop}
    if kind=="field_value":pages.add((owner+offset)&-4096)
    for page in pages:u.mem_map(page,4096)
    u.mem_write(code,raw)
    field=WORDS[seed]
    x1=WORDS[(seed+3)%len(WORDS)]
    if kind=="field_value":
        field&=(1<<width)-1
        u.mem_write(owner+offset,field.to_bytes(width//8,"little"))
    for reg,val in ((ac.UC_ARM64_REG_X0,owner),(ac.UC_ARM64_REG_X1,x1),(ac.UC_ARM64_REG_SP,sp),(ac.UC_ARM64_REG_X30,stop),(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)):
        u.reg_write(reg,val)
    writes={};expected_writes={};expected_reads=set()
    def expect(at,value):expected_writes.update({at+j:b for j,b in enumerate(value.to_bytes(8,"little"))})
    if spills:expect(sp-8,owner)
    if spills==2:expect(sp-16,x1)
    if frame and kind!="allocator_no_object_write":expected_reads.update(range(sp-8,sp))
    if kind=="field_value":expected_reads.update(range(owner+offset,owner+offset+width//8))
    reads=set();trace=[];bad=[]
    def access(uc,k,at,size,value,_):
        span=set(range(at,at+size))
        allowed=expected_writes.keys() if k==UC_MEM_WRITE else expected_reads
        if not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        if k==UC_MEM_WRITE:writes.update({at+j:(value>>(8*j))&255 for j in range(size)})
        else:reads.update(span)
    def step(uc,at,size,_):
        trace.append(at)
        if at!=code+4*(len(trace)-1) or size!=4:bad.append(("trace",at,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(code,stop,count=len(row["words"]))
    assert not bad and reads==expected_reads and writes==expected_writes,(hex(row["va"]),seed,bad,reads^expected_reads)
    assert len(trace)==len(row["words"]) and u.reg_read(ac.UC_ARM64_REG_PC)==stop
    assert u.reg_read(ac.UC_ARM64_REG_SP)==sp and u.reg_read(ac.UC_ARM64_REG_X30)==stop and u.reg_read(ac.UC_ARM64_REG_X1)==x1
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==(seed&1)*0xf0000000
    actual=u.reg_read(ac.UC_ARM64_REG_X0)
    rule={"allocator_no_object_write":0,"iterator_identity":1,"field_address":2,"field_value":3}[kind]
    # For allocator void bodies, X0 is only an observed register effect,
    # not a claim that the C++ constructor has a return value.
    return (row["va"],seed,rule,offset,width,frame,spills,owner,field,x1,actual,0)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17188
    report=json.loads((a.leaf/"coverage.json").read_text());assert report["elf_sha256"]==lift.SHA
    rows=json.loads((a.leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((a.leaf/"native-oracle-functions.json").read_text())}
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    a.out.mkdir()
    accepted=[];rejected=[];total=0
    with (a.out/"leaf-family-fixtures.txt").open("w") as f:
        f.write("gt403-leaf-family-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"];n=native.get(va)
            if not n or n["defined_symbol"]!="1" or n["semantic_model"] or not n["machine_lift"]:continue
            spec=classify(n["name"],row)
            if spec is None:continue
            # The exclusive-store loop had one prior generic leaf case; the
            # new controlled aligned eight-case replay is independent.
            assert oracle[va]==(1 if spec[0]=="exchange" else 2)
            assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3];raw=data[off:off+row["size"]]
            assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            decoded,reason=lift.decode_body([int(w,16) for w in row["words"]])
            assert reason is None and [list(o) for o in decoded]==row["ops"]
            try:cases=[fixture(row,spec,seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,model=PREFIX+spec[0],reason=type(error).__name__,diagnostic=str(error)));continue
            for case in cases:f.write(" ".join(f"{v:x}" for v in case)+"\n")
            accepted.append(dict(va=va,name=n["name"],model=PREFIX+spec[0],spec=list(spec),body_sha256=hashlib.sha256(raw).hexdigest(),native_cases=CASES))
            total+=len(cases)
    assert accepted and total==len(accepted)*CASES
    (a.out/"leaf-family-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,models=accepted,native_cases=total,rejected=rejected),indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=total,rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","leaf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
