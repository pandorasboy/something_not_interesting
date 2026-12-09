#!/usr/bin/env python3
"""Exact named CL_Vec component-address and short-circuit comparison bodies.

Require complete exact decoded shapes and existing independent machine
verification. Independently execute original instructions at all comparison
exit lanes plus equal and signed-zero/finite-boundary cases. Check complete
native returns, observed byte read sets, no writes, and unchanged FP state.
The raw address operation does not establish a valid array index or ABI.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf")]
import lift
import lift_calls as calls
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
RET=("return",0,0,0,64)
FALSE=("move",0,31,0,32)
TRUE=("const",0,0,1,32)
TYPES={"unsigned char":(1,False),"char":(1,False),"unsigned short":(2,False),"short":(2,False),
       "unsigned int":(4,False),"int":(4,False),"float":(4,True),"double":(8,True)}
PREFIX="VectorQueryModel::"
CASE_COUNT=12

def compare_shape(n,width,floating,equal):
    result=[]
    for i in range(n):
        off=i*width//8
        if floating:
            result.extend((("v_mem",0,0,off,width,True,0,-1,0,0),("v_mem",1,1,off,width,True,0,-1,0,0),
                           ("fp_cmp",0,0,1,width,False)))
        else:
            result.extend((("load",8,0,off,width),("load",9,1,off,width),("flagreg",31,8,9,32,"sub",0,0)))
        if i==n-1:
            result.extend((("select",0,31,31,32,1 if equal else 0,1),RET))
        elif floating and not equal:
            result.extend((("flagbranch",0,0,3,64,0),TRUE,RET))
        else:
            result.append(("flagbranch",0,0,4*n-2-2*i,64,1))
    if not floating or equal:
        for i in range(n-1):result.extend((FALSE if equal else TRUE,RET))
    return tuple(result)

def classify(name,ops):
    m=re.fullmatch(r"(CL_Vec([234])<([^>]+)>)::(.*)",name)
    if not m or m[3] not in TYPES:return None
    owner,n,kind,method=m[1],int(m[2]),m[3],m[4]
    size,floating=TYPES[kind]
    if method in ("operator[](unsigned int)","operator[](unsigned int) const"):
        if ops==(("extended",0,0,1,64,"add",False,2,size.bit_length()-1),RET):
            return "index_address",n,size,floating
    for equal,operator in ((True,"=="),(False,"!=")):
        if method==f"operator{operator}({owner} const&) const" and ops==compare_shape(n,size*8,floating,equal):
            return ("equal" if equal else "not_equal"),n,size,floating
    return None

FP32=(0,0x80000000,0x3f800000,0xbf800000,0x00800000,0x80800000,0x7f7fffff,0xff7fffff,0x3f000000,0xbe800000)
FP64=(0,0x8000000000000000,0x3ff0000000000000,0xbff0000000000000,0x0010000000000000,0x8010000000000000,0x7fefffffffffffff,0xffefffffffffffff,0x3fe0000000000000,0xbfd0000000000000)
INDICES=(0,1,2,3,4,0x7fffffff,0x80000000,0xffffffff,0x10000,0x12345678,17,0)
def inputs(spec,seed):
    query,n,size,floating=spec
    owner=0x200080+seed*8
    argument=0x300080+seed*8
    mask=(1<<(size*8))-1
    if floating:
        values=FP32 if size==4 else FP64
    else:
        values=(0,1,mask,mask>>1,(mask>>1)+1,17,0x5a&mask,0xa5&mask,0x12345678&mask,3)
    a=[values[(seed+2*i)%len(values)] for i in range(4)]
    b=a.copy()
    if seed in range(1,n+1):
        a[seed-1],b[seed-1]=values[2],values[3]
    elif seed==5:
        a=[0]*4;b=[(1<<(size*8-1)) if floating else 0]*4
    elif seed==6:
        a[n-1],b[n-1]=values[2],values[3]
    elif seed==7:
        a=[values[2]]*4;b=[values[3]]*4
    elif seed==9:
        a=[values[4]]*4;b=a.copy()
    elif seed==10:
        a=[values[6]]*4;b=a.copy()
    if query=="index_address":
        argument=INDICES[seed]|((0x12345678 if seed&1 else 0xdeadbeef)<<32)
    return owner,argument,a,b

def native_case(row,spec,seed):
    query,n,size,floating=spec
    CODE=0x10000;SP=0x70000800
    owner,arg,a,b=inputs(spec,seed)
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (CODE,owner&-4096,SP&-4096):u.mem_map(address,4096)
    u.mem_write(CODE,code)
    if query!="index_address":
        u.mem_map(arg&-4096,4096)
        for address,values in ((owner,a),(arg,b)):
            u.mem_write(address,b"".join(x.to_bytes(size,"little") for x in values))
    for reg,value in ((ac.UC_ARM64_REG_X0,owner),(ac.UC_ARM64_REG_X1,arg),(ac.UC_ARM64_REG_SP,SP),
                      (ac.UC_ARM64_REG_X30,CODE+len(code)),(ac.UC_ARM64_REG_NZCV,(15 if seed&1 else 0)<<28),
                      (ac.UC_ARM64_REG_FPCR,0),(ac.UC_ARM64_REG_FPSR,16 if seed&1 else 0)):
        u.reg_write(reg,value)
    read=[set(),set()];trace=[];bad=[]
    def access(uc,kind,addr,count,value,_):
        if kind==UC_MEM_WRITE or query=="index_address":
            bad.append("unexpected data access");uc.emu_stop();return
        for i,base in enumerate((owner,arg)):
            if base<=addr<addr+count<=base+n*size:
                read[i].update(range(addr-base,addr-base+count));return
        bad.append("out-of-component-range read");uc.emu_stop()
    def step(uc,addr,count,_):
        if count!=4 or addr<CODE or addr>=CODE+len(code) or (addr-CODE)%4:
            bad.append("out-of-extent execution");uc.emu_stop();return
        trace.append((addr-CODE)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    result=u.reg_read(ac.UC_ARM64_REG_X0)
    if bad or u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_X30)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_FPCR) or u.reg_read(ac.UC_ARM64_REG_FPSR)!=(16 if seed&1 else 0):
        raise AssertionError(f"native query contract mismatch {row['va']:x}/{seed}: {bad}")
    if query!="index_address" and result not in (0,1):raise AssertionError("non-Boolean native return")
    masks=[sum(1<<j for j in s) for s in read]
    return (owner,arg,*a,*b,result,*masks),trace

def load_artifact(path,expected):
    report=json.loads((path/"coverage.json").read_text())
    rows=json.loads((path/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((path/"native-oracle-functions.json").read_text())}
    assert report["elf_sha256"]==lift.SHA and len(rows)==len(oracle)==report["lifted"]==expected
    assert (path/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    return rows,oracle

def generate(leaf,artifact,catalog,manifest,out,verify):
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted={};counts=collections.Counter();tests=0;seen=set()
    with (out/"vector-queries.inc").open("w") as cpp,(out/"vector-queries-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-vector-queries-v1\n")
        for path,expected,is_call in ((leaf,summary["leaf_machine_lifts"],False),(artifact,summary["call_pipeline_machine_lifts"],True)):
            rows,oracle=load_artifact(path,expected)
            for row in sorted(rows,key=lambda r:r["va"]):
                va=row["va"]
                assert va not in seen;seen.add(va)
                if oracle[va]!=2 or va in existing and not existing[va].startswith(PREFIX):continue
                n=names[va]
                if not n["name"].startswith("CL_Vec") or n["defined_symbol"]!="1" or int(n["symbol_extent_bytes"] or 0)!=row["size"]:continue
                words=[int(w,16) for w in row["words"]]
                if is_call:
                    decoded,reason=calls.decode_extent(va,words)
                    if reason or decoded[1] or row["targets"]:continue
                    decoded=decoded[0]
                else:decoded,reason=lift.decode_body(words)
                assert not reason and [list(o) for o in decoded]==row["ops"] and 4*len(words)==row["size"]
                spec=classify(n["name"],tuple(map(tuple,decoded)))
                if spec is None:continue
                query,dimensions,size,floating=spec
                executed=set()
                for seed in range(CASE_COUNT):
                    values,trace=native_case(row,spec,seed);executed.update(trace)
                    fixtures.write("case "+" ".join(f"{x:x}" for x in (va,seed,*values))+"\n")
                    tests+=1
                assert executed==set(range(len(words))),f"unexercised original vector instructions {va:x}"
                model=PREFIX+query
                accepted[va]=dict(elf_va=f"{va:08x}",model=model,native_symbol=n["name"],dimensions=dimensions,
                    component_bytes=size,floating=floating,source="guarded_fp" if is_call else "leaf",
                    exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=CASE_COUNT)
                cpp.write(f"{{0x{va:x}ULL,{json.dumps(n['name'])},Query::{query},{dimensions}U,{size}U,{str(floating).lower()}}},\n")
                counts[query]+=1
        fixtures.write(f"end {tests:x}\n")
    assert accepted and tests==CASE_COUNT*len(accepted)
    if verify:assert {va:r["model"] for va,r in accepted.items()}=={va:m for va,m in existing.items() if m.startswith(PREFIX)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("vector-queries-evidence.tsv",list(next(iter(accepted.values()))))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted.values())
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=tests,models=dict(counts),
                guarded_fp_comparisons=sum(r["source"]=="guarded_fp" for r in accepted.values()),
                classification="candidate_until_compiled_semantic_replay_pass")
    (out/"vector-queries-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","artifact","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.artifact,a.catalog,a.manifest,a.out,a.verify_promoted)
