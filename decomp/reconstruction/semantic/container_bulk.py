#!/usr/bin/env python3
"""Exact-pattern semantic recovery for observed standard-library helpers.

The symbol signature and *complete* decoded instruction sequence must match
a known contract. No type/layout guesses from symbol spelling alone.
Vector strides are derived from exact ASR and modular-inverse multiplication
sequences on valid nonnegative element-aligned pointer differences.
Each accepted native entry is independently executed on four guarded inputs;
the compiled named C++ model is tested against those captured results.
"""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
from lift import SHA, decode_body

MASK=(1<<64)-1
SP=32
ZR=31
def ld(dst,base,off,width=64):return ("load",dst,base,off,width)
def st(src,base,off,width=64):return ("store",src,base,off,width)
def add(dst,src,imm):return ("add",dst,src,imm,64)
P=(("sub",SP,SP,16,64),st(0,SP,8))
E=(add(SP,SP,16),("return",0,0,0,64))
THIS=ld(0,SP,8)
ARG=ld(0,SP,0)
SAVE_ARG=st(1,SP,0)
IDENTITY=P+(THIS,)+E
NULL=P+(THIS,st(ZR,0,0))+E
COPY_REF=P+(SAVE_ARG,ARG,ld(1,0,0),THIS,st(1,0,0))+E
COPY_PTR=P+(SAVE_ARG,THIS,ld(1,SP,0),st(1,0,0))+E
def get_field(offset):return P+(THIS,ld(0,0,offset))+E
def field_ref(offset):return P+(THIS,add(0,0,offset))+E
def compare(equal):
    return P+(SAVE_ARG,THIS,ld(1,0,0),ARG,ld(0,0,0),
              ("flagreg",ZR,1,0,64,"sub",0,0),
              ("select",0,ZR,ZR,32,1 if equal else 0,1),
              ("bitfield",0,0,0,32,7,False))+E
TREE_INIT=P+(THIS,st(ZR,0,8,32),THIS,st(ZR,0,16),THIS,add(1,0,8),
             THIS,st(1,0,24),THIS,add(1,0,8),THIS,st(1,0,32))+E

MODELS={
    "iter_null":"PointerIteratorModel::null",
    "iter_ref_ctor":"PointerIteratorModel::from_reference",
    "iter_ptr_ctor":"PointerIteratorModel::from_pointer",
    "iter_base":"PointerIteratorModel::base",
    "iter_deref":"PointerIteratorModel::dereference_address",
    "iter_arrow":"PointerIteratorModel::arrow_address",
    "iter_advance":"PointerIteratorModel::advance",
    "iter_retreat":"PointerIteratorModel::retreat",
    "iter_equal":"PointerIteratorModel::equal",
    "iter_not_equal":"PointerIteratorModel::not_equal",
    "node_left":"NodeLinksModel::left_node",
    "node_right":"NodeLinksModel::right_node",
    "tree_begin":"TreeHeaderModel::begin_node",
    "tree_end":"TreeHeaderModel::end_node",
    "tree_root":"TreeHeaderModel::root_node",
    "tree_root_ref":"TreeHeaderModel::root_reference",
    "tree_left_ref":"TreeHeaderModel::leftmost_reference",
    "tree_right_ref":"TreeHeaderModel::rightmost_reference",
    "tree_size":"TreeHeaderModel::size",
    "tree_initialize":"TreeHeaderModel::initialize",
    "vector_size":"VectorSpanModel::size",
    "vector_capacity":"VectorSpanModel::capacity",
}

def split_owner(name,prefix):
    if not name.startswith(prefix+"<"):return None
    depth=0
    start=len(prefix)
    for i in range(start,len(name)):
        char=name[i]
        if char=="<":depth+=1
        elif char==">":
            depth-=1
            if depth==0:
                if name[i+1:i+3]!="::":return None
                return name[:i+1],name[start+1:i],name[i+3:]
    return None

def first_template_arg(args):
    depth=0
    for i,char in enumerate(args):
        if char=="<":depth+=1
        elif char==">":depth-=1
        elif char=="," and depth==0:return args[:i].strip()
    return args.strip()

def vector_stride(ops,finish_offset):
    prefix=P+(THIS,ld(0,0,finish_offset),("move",1,0,0,64),
              THIS,ld(0,0,0),("regop",0,1,0,64,"sub",0,0))
    if ops[:len(prefix)]!=prefix or ops[-len(E):]!=E:return None
    tail=ops[len(prefix):-len(E)]
    if not tail:return 1
    if len(tail)==1:
        op=tail[0]
        if op[:3]==("bitfield",0,0) and op[4:]==(64,63,True) and 0<=op[3]<=16:
            return 1<<op[3]
        return None
    if tail[0][:3]!=("bitfield",1,0) or tail[0][4:]!=(64,63,True):
        return None
    shift=tail[0][3]
    if shift>16 or tail[-1]!=("madd",0,1,0,64,ZR,False):return None
    c=tail[1]
    if c[:3]!=("const",0,0) or c[4:]!=(64,):return None
    inv=c[3]
    for op in tail[2:-1]:
        if op[:3]==("keep",0,0) and op[4]==64:
            inv=(inv&~(65535<<op[5]))|op[3]
        elif op[:3]==("add",0,0) and op[4:]==(64,):
            inv=(inv+op[3])&MASK
        else:return None
    if inv&1==0:return None
    odd=pow(inv,-1,1<<64)
    stride=odd<<shift
    # Proof: delta = stride*n <= INT64_MAX. ASR gives odd*n;
    # multiplication by odd^-1 modulo 2^64 then gives n exactly.
    return stride if 0<stride<=65536 else None

def identify(name,ops):
    n=split_owner(name,"__gnu_cxx::__normal_iterator")
    if n:
        owner,args,m=n
        ptr=first_template_arg(args)
        if not ptr.endswith("*"):return None
        if m=="__normal_iterator()" and ops==NULL:return "iter_null",0
        if m==f"__normal_iterator({ptr} const&)" and ops==COPY_REF:return "iter_ref_ctor",0
        if m=="base() const" and ops==IDENTITY:return "iter_base",0
        if m=="operator*() const" and ops==get_field(0):return "iter_deref",0
        if m=="operator->() const" and ops==get_field(0):return "iter_arrow",0
        if m in ("operator++()","operator--()"):
            start=P+(THIS,ld(0,0,0))
            end=(THIS,st(1,0,0),THIS)+E
            if len(ops)==len(start)+1+len(end) and ops[:len(start)]==start and ops[-len(end):]==end:
                op=ops[len(start)]
                increment=m=="operator++()"
                if op[:3]==("add" if increment else "sub",1,0) and op[4:]==(64,) and 0<op[3]<=65536:
                    return ("iter_advance" if increment else "iter_retreat"),op[3]
        return None
    for prefix in ("std::_Rb_tree_iterator","std::_Rb_tree_const_iterator"):
        n=split_owner(name,prefix)
        if n:
            owner,args,m=n
            ctor=prefix.split("::")[-1]
            if m==ctor+"()" and ops==NULL:return "iter_null",0
            if m in (ctor+"(std::_Rb_tree_node_base*)",ctor+"(std::_Rb_tree_node_base const*)") and ops==COPY_PTR:
                return "iter_ptr_ctor",0
            if prefix.endswith("_const_iterator") and m==f"{ctor}(std::_Rb_tree_iterator<{args}> const&)" and ops==COPY_REF:
                return "iter_ref_ctor",0
            for equal,method in ((True,"operator=="),(False,"operator!=")):
                if m==f"{method}({owner} const&) const" and ops==compare(equal):
                    return ("iter_equal" if equal else "iter_not_equal"),0
            return None
    n=split_owner(name,"std::_Rb_tree")
    if n:
        _,_,m=n
        if m in ("_S_left(std::_Rb_tree_node_base*)","_S_left(std::_Rb_tree_node_base const*)") and ops==get_field(16):
            return "node_left",0
        if m in ("_S_right(std::_Rb_tree_node_base*)","_S_right(std::_Rb_tree_node_base const*)") and ops==get_field(24):
            return "node_right",0
        for signatures,shape,mode in (
            (("_M_begin()","_M_begin() const"),get_field(16),"tree_begin"),
            (("_M_end()","_M_end() const"),field_ref(8),"tree_end"),
            (("_M_root() const",),get_field(16),"tree_root"),
            (("_M_root()",),field_ref(16),"tree_root_ref"),
            (("_M_leftmost()",),field_ref(24),"tree_left_ref"),
            (("_M_rightmost()",),field_ref(32),"tree_right_ref"),
            (("size() const",),get_field(40),"tree_size"),
        ):
            if m in signatures and ops==shape:return mode,0
        if m.startswith("_Rb_tree_impl<") and m.endswith(">::_M_initialize()") and ops==TREE_INIT:
            return "tree_initialize",0
        return None
    n=split_owner(name,"std::vector")
    if n and first_template_arg(n[1])!="bool":
        if n[2]=="size() const":
            stride=vector_stride(ops,8)
            if stride:return "vector_size",stride
        if n[2]=="capacity() const":
            stride=vector_stride(ops,16)
            if stride:return "vector_capacity",stride
    return None

def words_to_bytes(words):
    return b"".join(w.to_bytes(8,"little") for w in words)
def bytes_to_words(data):
    assert len(data)==48
    return [int.from_bytes(data[i:i+8],"little") for i in range(0,48,8)]

def native_case(row,spec,seed):
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
    mode,stride=spec
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    CODE=0x10000
    OBJ=0x200080
    OTHER=0x300080
    STACK=0x70000800
    obj=[(0x9e3779b97f4a7c15*(i+1)+seed*0x10001)&MASK for i in range(6)]
    other=[(0x123456789abcdef0+i*0x100003+seed*17)&MASK for i in range(6)]
    obj[0]=0x500000+seed*0x10000
    other[0]=obj[0] if seed%2==0 else obj[0]+8
    arg=0x600000+seed*0x10000 if mode=="iter_ptr_ctor" else OTHER
    if mode.startswith("vector_"):
        start=0 if seed==0 else 0x500000+seed*0x100000
        used=(0,1,7,31)[seed]
        reserved=(0,8,13,64)[seed]
        obj[:3]=[start,start+used*stride,start+reserved*stride]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (CODE,OBJ-128,OTHER-128,STACK&-4096):
        u.mem_map(address,4096)
    u.mem_write(CODE,code)
    for address,values in ((OBJ,obj),(OTHER,other)):
        u.mem_write(address-32,bytes([0xa5])*112)
        u.mem_write(address,words_to_bytes(values))
    for reg,value in ((UC_ARM64_REG_X0,OBJ),(UC_ARM64_REG_X1,arg),
                      (UC_ARM64_REG_SP,STACK),(UC_ARM64_REG_X30,CODE+len(code))):
        u.reg_write(reg,value)
    written=set();bad=[]
    def hook(uc,kind,addr,size,value,_):
        within_obj=OBJ<=addr<addr+size<=OBJ+48
        within_other=OTHER<=addr<addr+size<=OTHER+48
        within_stack=STACK-16<=addr<addr+size<=STACK
        if kind==UC_MEM_WRITE and within_obj:
            written.update(range(addr-OBJ,addr-OBJ+size))
        elif within_stack or (kind!=UC_MEM_WRITE and (within_obj or within_other)):
            pass
        else:
            bad.append((kind,addr,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    wanted=set()
    if mode in ("iter_null","iter_ref_ctor","iter_ptr_ctor","iter_advance","iter_retreat"):
        wanted=set(range(8))
    elif mode=="tree_initialize":
        wanted=set(range(8,12))|set(range(16,40))
    if (bad or written!=wanted or u.reg_read(UC_ARM64_REG_SP)!=STACK
            or u.reg_read(UC_ARM64_REG_PC)!=CODE+len(code)):
        raise AssertionError(f"native semantic contract mismatch at {row['va']:x}, case {seed}: {bad}, {written}, {wanted}")
    if bytes(u.mem_read(OTHER,48))!=words_to_bytes(other):
        raise AssertionError("source object changed")
    for address in (OBJ,OTHER):
        if bytes(u.mem_read(address-32,32))!=bytes([0xa5])*32 or bytes(u.mem_read(address+48,32))!=bytes([0xa5])*32:
            raise AssertionError("guard changed")
    actual=bytes_to_words(bytes(u.mem_read(OBJ,48)))
    result=u.reg_read(UC_ARM64_REG_X0)
    return [OBJ,arg,*obj,*other,*actual,result]

def generate(leaf,catalog,semantic,out,minimum,verify_promoted):
    coverage=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    native_summary=json.loads((leaf/"native-oracle.json").read_text())
    if coverage["elf_sha256"]!=SHA or summary["elf_sha256"]!=SHA:
        raise ValueError("ELF provenance mismatch")
    if (leaf/"native-cpp-result.txt").read_text().strip()!=f"{native_summary['native_cases_passed']} direct native/compiled C++ fixture cases passed":
        raise ValueError("missing direct compiled native verification")
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==coverage["lifted"]==summary.get("leaf_machine_lifts",summary["machine_lifts"])
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r["name"] for r in csv.DictReader(f,delimiter="\t")}
    with semantic.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[]; rejected=collections.Counter(); counts=collections.Counter()
    fixtures=0
    with (out/"container-fixtures.txt").open("w",encoding="ascii") as f:
        f.write("gt403-container-fixtures-v1\n")
        for row in sorted(rows,key=lambda x:x["va"]):
            va=row["va"]
            words=[int(w,16) for w in row["words"]]
            decoded,reason=decode_body(words)
            if reason or len(words)*4!=row["size"] or [list(o) for o in decoded]!=row["ops"]:
                raise ValueError(f"machine manifest mismatch {va:x}")
            spec=identify(names[va],tuple(tuple(o) for o in decoded))
            if spec is None:continue
            mode,stride=spec
            model=MODELS[mode]+(f" (stride={stride})" if stride else "")
            if va in existing and existing[va]!=model:continue
            if oracle[va]!=2:
                rejected["machine_oracle_not_both"]+=1;continue
            for seed in range(4):
                native=native_case(row,spec,seed)
                f.write(f"case {va:x} {seed:x} {mode} {stride:x} "+" ".join(f"{v:x}" for v in native)+"\n")
                fixtures+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=names[va],
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),
                native_cases=4,classification="standard_library_nonowning_semantic_model"))
            counts[mode]+=1
        f.write(f"end {fixtures:x}\n")
    assert len(accepted)>=minimum and len({r["elf_va"] for r in accepted})==len(accepted)
    if verify_promoted:
        committed={va:model for va,model in existing.items()
            if model.startswith(("PointerIteratorModel::","NodeLinksModel::","TreeHeaderModel::","VectorSpanModel::"))}
        actual={int(r["elf_va"],16):r["model"] for r in accepted}
        if actual!=committed:
            raise ValueError(f"committed container manifest mismatch: missing={set(committed)-set(actual)}, extra={set(actual)-set(committed)}, different={[va for va in actual.keys()&committed.keys() if actual[va]!=committed[va]]}")
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("container-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted)
    report=dict(accepted_addresses=len(accepted),native_cases=fixtures,models=dict(counts),
                rejected=dict(rejected),elf_sha256=SHA,
                classification="candidate_until_compiled_semantic_fixtures_pass")
    (out/"container-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--leaf",required=True,type=pathlib.Path)
    p.add_argument("--catalog",required=True,type=pathlib.Path)
    p.add_argument("--semantic",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    p.add_argument("--minimum",type=int,default=1000)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.semantic,a.out,a.minimum,a.verify_promoted)
