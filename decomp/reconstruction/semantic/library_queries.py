#!/usr/bin/env python3
"""Exact read-only library query contracts and independent guarded native cases.

Recover allocator capacity constants, first-member reference helpers,
unavailable deleter queries and nonnull stored-pointer tests. No lifetime
operations, ownership, actual validity, or inferred template element size.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift
from container_bulk import split_owner
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
RET=("return",0,0,0,64)
P16=(("sub",32,32,16,64),("store",0,32,8,64))
E16=(("add",32,32,16,64),RET)
P32=(("sub",32,32,32,64),("store",0,32,8,64))
E32=(("add",32,32,32,64),RET)
ARG_SPILL=("store",1,32,0,64)
PREFIX="LibraryQueryModel::"

def constant(ops):
    if not ops or ops[0][:3]!=("const",0,0) or ops[0][4:]!=(64,):return None
    result=ops[0][3]
    for op in ops[1:]:
        if op[:3]!=("keep",0,0) or op[4]!=64:return None
        result=(result&~(65535<<op[5]))|op[3]
    return result

def classify(name,ops):
    if re.fullmatch(r"(?:__gnu_cxx::new_allocator|ubiservices::ContainerAllocator)<.+>::max_size\(\) const",name):
        value=None
        if ops[:2]==P16 and ops[-2:]==E16:value=constant(ops[2:-2])
        if ops[:2]==P32 and ops[-2:]==E32:
            body=ops[2:-2]
            if ("store",0,32,24,64) in body:
                i=body.index(("store",0,32,24,64))
                a,b=constant(body[:i]),constant(body[i+1:])
                if a is not None and a==b:value=a
        if value is not None and value>0:return "allocator_max_size",value
    owner=split_owner(name,"std::_Select1st")
    if owner and owner[1].startswith("std::pair<") and owner[2]==f"operator()({owner[1].strip()} const&) const" and ops==P16+(ARG_SPILL,("load",0,32,0,64))+E16:
        return "pair_first_reference",0
    if re.fullmatch(r"boost::detail::sp_counted_impl_\w+<.+>::(?:get_deleter\(std::type_info const&\)|get_local_deleter\(std::type_info const&\)|get_untyped_deleter\(\))",name) and ops==(("move",0,31,0,64),RET):
        return "null_deleter_query",0
    if re.fullmatch(r"ubiservices::SmartPtr<.+>::isValid\(\) const",name) and ops==P16+(("load",0,32,8,64),("load",0,0,0,64),
            ("flagreg",31,0,31,64,"sub",0,0),("select",0,31,31,32,0,1),("bitfield",0,0,0,32,7,False))+E16:
        return "stored_pointer_nonnull",0
    if re.fullmatch(r"std::__alloc_neq<(.+), true>::_S_do_it\(\1 const&, \1 const&\)",name) and ops==P16+(ARG_SPILL,("const",0,0,0,32))+E16:
        return "allocator_not_equal_false",0

POINTERS=(0,1,0x8000000000000000,0xffffffffffffffff)
def native_case(row,spec,seed):
    rule,param=spec
    CODE=0x10000;OWNER=0x200080+seed*8;ARG=0x300080+seed*8;SP=0x70000800
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (CODE,OWNER&-4096,ARG&-4096,SP&-4096):u.mem_map(address,4096)
    u.mem_write(CODE,code)
    pointer=POINTERS[seed]
    u.mem_write(OWNER,pointer.to_bytes(8,"little"))
    for reg,value in ((ac.UC_ARM64_REG_X0,OWNER),(ac.UC_ARM64_REG_X1,ARG),(ac.UC_ARM64_REG_SP,SP),
                      (ac.UC_ARM64_REG_X30,CODE+len(code)),(ac.UC_ARM64_REG_NZCV,(15 if seed&1 else 0)<<28)):
        u.reg_write(reg,value)
    written=set();read=set();expected={};expected_reads=set();bad=[]
    def expect(address,value):
        expected.update({address+j:b for j,b in enumerate(value.to_bytes(8,"little"))})
    if rule!="null_deleter_query":
        frame=row["ops"][0][3]
        expect(SP-frame+8,OWNER)
        if frame==32:
            assert rule=="allocator_max_size"
            expect(SP-8,param)
        if rule in ("pair_first_reference","allocator_not_equal_false"):expect(SP-16,ARG)
        if rule=="pair_first_reference":expected_reads.update(range(SP-16,SP-8))
        if rule=="stored_pointer_nonnull":
            expected_reads.update(range(SP-8,SP));expected_reads.update(range(OWNER,OWNER+8))
    def hook(uc,kind,addr,size,value,_):
        span=set(range(addr,addr+size))
        if kind==UC_MEM_WRITE and span<=expected.keys():written.update(span)
        elif kind!=UC_MEM_WRITE and span<=expected_reads:read.update(span)
        else:bad.append((kind,addr,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    if bad or read!=expected_reads or written!=expected.keys() or u.reg_read(ac.UC_ARM64_REG_PC)!=CODE+len(code) or u.reg_read(ac.UC_ARM64_REG_SP)!=SP or u.reg_read(ac.UC_ARM64_REG_X30)!=CODE+len(code):
        raise AssertionError(f"native query read/write/return mismatch {row['va']:x}: {bad}")
    if {a:u.mem_read(a,1)[0] for a in written}!=expected:raise AssertionError("unexpected stack spill values")
    return ARG,pointer,u.reg_read(ac.UC_ARM64_REG_X0)

def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted={};counts=collections.Counter();tests=0
    with (out/"library-queries.inc").open("w") as cpp,(out/"library-queries-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-library-queries-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"]
            if oracle[va]!=2 or va in existing and not existing[va].startswith(PREFIX):continue
            n=names[va]
            if n["defined_symbol"]!="1" or int(n["symbol_extent_bytes"] or 0)!=row["size"]:continue
            words=[int(w,16) for w in row["words"]]
            decoded,reason=lift.decode_body(words)
            assert not reason and [list(o) for o in decoded]==row["ops"] and 4*len(words)==row["size"]
            spec=classify(n["name"],tuple(map(tuple,decoded)))
            if spec is None:continue
            rule,param=spec
            for seed in range(len(POINTERS)):
                arg,pointer,result=native_case(row,spec,seed)
                fixtures.write("case "+" ".join(f"{x:x}" for x in (va,seed,arg,pointer,result))+"\n")
                tests+=1
            accepted[va]=dict(elf_va=f"{va:08x}",model=PREFIX+rule,native_symbol=n["name"],parameter=param,
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=len(POINTERS))
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(n['name'])},Query::{rule},0x{param:x}ULL}},\n")
            counts[rule]+=1
        fixtures.write(f"end {tests:x}\n")
    assert accepted and tests==len(POINTERS)*len(accepted)
    if verify:assert {va:r["model"] for va,r in accepted.items()}=={va:m for va,m in existing.items() if m.startswith(PREFIX)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("library-queries-evidence.tsv",list(next(iter(accepted.values()))))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted.values())
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=tests,models=dict(counts),
                classification="candidate_until_compiled_semantic_replay_pass")
    (out/"library-queries-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
