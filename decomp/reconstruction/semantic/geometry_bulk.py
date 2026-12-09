#!/usr/bin/env python3
"""Prove typed geometry byte dataflow, independently emulate original words,
and generate native-derived fixtures for the shared typed C++ model.

Symbol spelling alone is not sufficient. Every accepted body is redecoded,
its byte dataflow is checked for disjoint ordinary storage values, and exact
native writes and return-pointer identity (where applicable) are checked.
No native ABI or class layout is claimed.
"""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import re
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
from lift import SHA, decode_body

TYPES={"unsigned char":("std::uint8_t",1),"char":("char",1),
       "unsigned short":("std::uint16_t",2),"short":("std::int16_t",2),
       "unsigned int":("std::uint32_t",4),"int":("std::int32_t",4),
       "float":("float",4),"double":("double",8)}
CORNERS={"set_top_left":(0,1),"set_top_right":(2,1),
         "set_bottom_left":(0,3),"set_bottom_right":(2,3)}
CASES=(0,1,2,3)

def identify(name):
    v=re.fullmatch(r"CL_Vec([234])<([^>]+)>::(.*)",name)
    if v:
        n,typ,member=int(v[1]),v[2],v[3]
        if typ not in TYPES:return None
        owner=f"CL_Vec{n}"
        ctor=owner+"("
        if member==ctor+")":return ("vector",typ,n,"zero",0)
        if member.startswith(ctor) and member.endswith(")"):
            arg=member[len(ctor):-1]
            other=re.fullmatch(r"CL_Vec([1234])<([^>]+)> const&",arg)
            if other and other[2]==typ:return ("vector",typ,n,"from_vector",int(other[1]))
            if n==2 and arg==f"CL_Pointx<{typ}> const&":
                return ("vector",typ,n,"from_point",2)
            if arg==", ".join([typ+" const&"]*n):
                return ("vector",typ,n,"from_components",0)
        if member==f"operator=({owner}<{typ}> const&)":return ("vector",typ,n,"copy_from",n)
        if member==f"operator {typ}*()":return ("vector",typ,n,"data",0)
        if member==f"operator {typ}* const() const":return ("vector",typ,n,"native_const_data",0)
    r=re.fullmatch(r"CL_Rectx<([^>]+)>::(.*)",name)
    if r and r[1] in TYPES:
        typ,member=r[1],r[2]
        if member=="CL_Rectx()":return ("rect",typ,4,"zero",0)
        if member==f"CL_Rectx(CL_Sizex<{typ}> const&)":return ("rect",typ,4,"from_size",2)
        if typ=="int" and member=="CL_Rectx(int, int, int, int)":return ("rect",typ,4,"from_edges",0)
        for corner in CORNERS:
            if member==f"{corner}(CL_Vec2<{typ}> const&)":return ("rect",typ,4,corner,2)
    return None

def contract(spec):
    family,typ,n,mode,m=spec
    width=TYPES[typ][1]
    expected={};sources={}
    def component(dst,src=None,offset=0,register=False):
        for j in range(width):
            expected[dst*width+j]=0 if src is None else (
                ("reg" if register else "mem",src,offset+j))
    if mode=="zero":
        for i in range(n):component(i)
    elif mode in ("from_vector","from_point","copy_from"):
        sources[1]=m*width
        for i in range(n):
            component(i,1,i*width) if i<m else component(i)
    elif mode=="from_components":
        for i in range(n):
            sources[i+1]=width;component(i,i+1)
    elif mode=="from_size":
        sources[1]=2*width
        component(0);component(1);component(2,1);component(3,1,width)
    elif mode=="from_edges":
        for i in range(n):component(i,i+1,register=True)
    elif mode in CORNERS:
        sources[1]=2*width
        for i,dst in enumerate(CORNERS[mode]):component(dst,1,i*width)
    elif mode not in ("data","native_const_data"):raise AssertionError(spec)
    return expected,sources

def prove(row,spec):
    words=[int(w,16) for w in row["words"]]
    ops,reason=decode_body(words)
    if reason or len(words)*4!=row["size"] or [list(o) for o in ops]!=row["ops"]:
        raise ValueError(f"machine manifest mismatch {row['va']:x}")
    expected,sources=contract(spec)
    regs={i:[("reg",i,j) for j in range(8)] for i in range(18)}
    regs[31]=[0]*8
    initial={i:list(v) for i,v in regs.items()}
    stores={}
    def load(base,off,bits):
        if base not in sources or regs[base]!=initial[base] or off<0 or off+bits//8>sources[base]:
            raise ValueError("unproven source read")
        return [("mem",base,off+j) for j in range(bits//8)]+[0]*(8-bits//8)
    def store(rd,base,off,bits):
        if base!=0 or regs[base]!=initial[base] or off<0 or off+bits//8>spec[2]*TYPES[spec[1]][1]:
            raise ValueError("unproven destination store")
        for j in range(bits//8):stores[off+j]=regs[rd][j]
    try:
        for i,op in enumerate(ops):
            kind,rd,base,off,bits,*extra=op
            if kind=="return" and i==len(ops)-1:break
            if kind=="load":regs[rd]=load(base,off,bits)
            elif kind=="loadpair":
                a,b=load(base,off,bits),load(base,off+bits//8,bits)
                regs[rd],regs[extra[0]]=a,b
            elif kind=="store":store(rd,base,off,bits)
            elif kind=="storepair":
                store(rd,base,off,bits);store(extra[0],base,off+bits//8,bits)
            else:return False
    except ValueError:return False
    return stores==expected and regs[0]==initial[0]

def inputs(seed,arg):
    if seed==1:return bytes(32)
    if seed==2:return bytes([255])*32
    return bytes((seed*97+arg*53+i*29+(seed+1)*(i+1))&255 for i in range(32))

def native_case(row,spec,seed):
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
    from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X30,UC_ARM64_REG_PC
    expected,sources=contract(spec)
    family,typ,n,mode,m=spec
    width=TYPES[typ][1]
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    code_addr=0x10000
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(code_addr,4096);u.mem_write(code_addr,code)
    base=[0x200000+i*0x10000+128 for i in range(5)]
    for i,a in enumerate(base):
        u.mem_map(a-128,4096)
        u.mem_write(a-32,bytes([0xa5])*96);u.mem_write(a,inputs(seed,i))
        value=int.from_bytes(inputs(seed,i)[:width],"little") if mode=="from_edges" and i else a
        u.reg_write(UC_ARM64_REG_X0+i,value)
    u.reg_write(UC_ARM64_REG_X30,code_addr+len(code))
    written=set();bad=[]
    def access(uc,kind,addr,size,value,_):
        if kind==UC_MEM_WRITE:
            if not base[0]<=addr<addr+size<=base[0]+n*width:
                bad.append(("write",addr,size));uc.emu_stop();return
            written.update(range(addr-base[0],addr-base[0]+size))
        elif not any(base[a]<=addr<addr+size<=base[a]+count for a,count in sources.items()):
            bad.append(("read",addr,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.emu_start(code_addr,code_addr+len(code),count=len(row["words"]))
    result=bytes(u.mem_read(base[0],n*width))
    wanted=bytearray(inputs(seed,0)[:n*width])
    for offset,token in expected.items():
        wanted[offset]=0 if token==0 else inputs(seed,token[1])[token[2]]
    if bad or written!=set(expected) or result!=wanted or u.reg_read(UC_ARM64_REG_PC)!=code_addr+len(code):
        raise AssertionError(f"native geometry mismatch at {row['va']:x}, case {seed}: {bad}")
    if mode in ("data","native_const_data") and u.reg_read(UC_ARM64_REG_X0)!=base[0]:
        raise AssertionError("incorrect native component pointer")
    if bytes(u.mem_read(base[0]-32,32))!=bytes([0xa5])*32 or bytes(u.mem_read(base[0]+32,32))!=bytes([0xa5])*32:
        raise AssertionError("guard changed")
    return result

CPP=r"""#include "gt403/geometry_model.hpp"
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <cstring>
using namespace gt403::geometry;
using Bytes=std::array<std::uint8_t,32>;
static_assert(sizeof(float)==4 && sizeof(double)==8);
static_assert(std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559);
Bytes input(unsigned seed,unsigned arg) {
    Bytes b{};
    for(unsigned i=0;i<b.size();++i)
        b[i]=seed==1?0:seed==2?255:static_cast<std::uint8_t>(seed*97+arg*53+i*29+(seed+1)*(i+1));
    return b;
}
template<class T,std::size_t N>
VectorModel<T,N> vector_input(unsigned seed,unsigned arg) {
    VectorModel<T,N> v;
    const auto b=input(seed,arg);
    std::memcpy(v.components.data(),b.data(),N*sizeof(T));
    return v;
}
template<class T,std::size_t N>
std::array<T,N> scalar_inputs(unsigned seed) {
    std::array<T,N> a{};
    for(std::size_t i=0;i<N;++i) {
        const auto b=input(seed,static_cast<unsigned>(i+1));
        std::memcpy(&a[i],b.data(),sizeof(T));
    }
    return a;
}
template<class T,std::size_t N,std::size_t M>
bool vector_case(unsigned mode,unsigned seed,const Bytes& want) {
    auto dst=vector_input<T,N>(seed,0);
    if(mode==0)dst=VectorModel<T,N>::zero();
    else if(mode==1)dst=VectorModel<T,N>::template from_vector<M>(vector_input<T,M>(seed,1));
    else if(mode==2)dst=VectorModel<T,N>::from_components(scalar_inputs<T,N>(seed));
    else if(mode==3) {
        const auto src=vector_input<T,N>(seed,1);
        if(&dst.copy_from(src)!=&dst)return false;
    } else if(mode==4) {
        if(dst.data()!=dst.components.data())return false;
    } else if(mode==5) {
        const auto& c=dst;
        if(c.native_const_data()!=dst.components.data())return false;
    } else return false;
    return std::memcmp(dst.components.data(),want.data(),N*sizeof(T))==0;
}
template<class T>
bool rect_case(unsigned mode,unsigned seed,const Bytes& want) {
    auto dst=RectModel<T>::from_edges(vector_input<T,4>(seed,0).components);
    const auto src=vector_input<T,2>(seed,1);
    if(mode==0)dst=RectModel<T>::zero();
    else if(mode==1)dst=RectModel<T>::from_size(src);
    else if(mode==2)dst=RectModel<T>::from_edges(scalar_inputs<T,4>(seed));
    else if(mode==3)dst.set_top_left(src);
    else if(mode==4)dst.set_top_right(src);
    else if(mode==5)dst.set_bottom_left(src);
    else if(mode==6)dst.set_bottom_right(src);
    else return false;
    std::array<T,4> out{};
    copy_component(out[0],dst.left);copy_component(out[1],dst.top);
    copy_component(out[2],dst.right);copy_component(out[3],dst.bottom);
    return std::memcmp(out.data(),want.data(),4*sizeof(T))==0;
}
void check(bool ok,std::uint64_t va,unsigned seed) {
    if(!ok){std::cerr<<"semantic differential mismatch "<<std::hex<<va<<" case "<<seed<<"\n";std::exit(1);}
}
int main() {
"""

def generate(leaf,catalog,semantic,out,minimum,verify_promoted):
    coverage=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    if coverage["elf_sha256"]!=SHA or summary["elf_sha256"]!=SHA:
        raise ValueError("ELF provenance mismatch")
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==coverage["lifted"]
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r["name"] for r in csv.DictReader(f,delimiter="\t")}
    with semantic.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];rejected=collections.Counter();fixtures=0
    vmode={"zero":0,"from_vector":1,"from_point":1,"from_components":2,"copy_from":3,"data":4,"native_const_data":5}
    rmode={"zero":0,"from_size":1,"from_edges":2,"set_top_left":3,"set_top_right":4,"set_bottom_left":5,"set_bottom_right":6}
    with (out/"geometry-fixtures.cpp").open("w") as cpp:
        cpp.write(CPP)
        for row in sorted(rows,key=lambda x:x["va"]):
            va=row["va"]
            spec=identify(names[va])
            if spec is None:continue
            if oracle[va]!=2:
                rejected["machine_oracle_not_both"]+=1;continue
            if not prove(row,spec):
                rejected["symbolic_contract_mismatch"]+=1;continue
            family,typ,n,mode,m=spec
            cpp_type=TYPES[typ][0]
            # A point conversion is a two-component prefix copy into the
            # vector model; it does not assert a native Point class layout.
            method="from_vector" if mode=="from_point" else mode
            model=(f"VectorModel<{typ},{n}>::{method}" if family=="vector" else f"RectModel<{typ}>::{mode}")
            if method=="from_vector":model+=f"<{m}>"
            if va in existing and existing[va]!=model:continue
            for seed in CASES:
                native=native_case(row,spec,seed)
                want="Bytes{"+",".join(str(b) for b in native)+"}"
                call=(f"vector_case<{cpp_type},{n},{m or 1}>({vmode[mode]},{seed},{want})" if family=="vector"
                      else f"rect_case<{cpp_type}>({rmode[mode]},{seed},{want})")
                cpp.write(f"    check({call},0x{va:x}ULL,{seed});\n")
                fixtures+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=names[va],
                                 exact_words_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])).hexdigest(),
                                 native_cases=len(CASES),classification="typed_semantic_model_disjoint_storage"))
        cpp.write(f'    std::cout<<"{fixtures} geometry differential cases passed\\n";\n}}\n')
    assert len(accepted)>=minimum and len({r["elf_va"] for r in accepted})==len(accepted)
    if verify_promoted:
        committed={va:model for va,model in existing.items()
                   if model.startswith(("VectorModel<","RectModel<"))}
        actual={int(r["elf_va"],16):r["model"] for r in accepted}
        if actual!=committed:
            raise ValueError(f"committed geometry manifest mismatch: missing={set(committed)-set(actual)}, extra={set(actual)-set(committed)}, different={[va for va in actual.keys()&committed.keys() if actual[va]!=committed[va]]}")
    for name,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("geometry-evidence.tsv",list(accepted[0]))):
        with (out/name).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted)
    report=dict(accepted_addresses=len(accepted),native_cases=fixtures,rejected=dict(rejected),
                elf_sha256=SHA,classification="candidate_until_compiled_semantic_fixtures_pass")
    (out/"geometry-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--leaf",required=True,type=pathlib.Path)
    p.add_argument("--catalog",required=True,type=pathlib.Path)
    p.add_argument("--semantic",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    p.add_argument("--minimum",type=int,default=100)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.semantic,a.out,a.minimum,a.verify_promoted)
