#!/usr/bin/env python3
"""Prove matrix representation transforms using symbolic byte dataflow.

Only exact signatures plus complete original instruction bodies are admitted.
PC-relative constants, arithmetic except modular component add/sub, and
unresolved calls are rejected. Four guarded independent ARM64 cases exercise
each proven storage transform, including all component indices for accessors.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,struct,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
TYPES={"int":("std::uint32_t",4),"float":("float",4),"double":("double",8)}
RET=("return",0,0,0,64)
def identify(name):
    match=re.fullmatch(r"CL_Mat([234])<(int|float|double)>::(.*)",name)
    if not match:return None
    n,t,member=int(match[1]),match[2],match[3]
    cls=f"CL_Mat{n}"
    if member==cls+"()":return t,n,"default",0
    m=re.fullmatch(r"(?:CL_Mat[234]|operator=)\(CL_Mat([234])<"+t+r"> const&\)",member)
    if m:return t,n,"assign" if member.startswith("operator=") else "from_matrix",int(m[1])
    if member==cls+f"({t} const*)":return t,n,"from_array",n
    if t=="int" and member==cls+"(char const*)":return t,n,"from_unsigned_bytes",n
    if member==cls+"("+", ".join([t]*(n*n))+")":return t,n,"from_components",0
    if member in ("null()","identity()"):return t,n,"zero" if member=="null()" else "identity",0
    if member==f"transpose(CL_Mat{n}<{t}> const&)":return t,n,"transpose",n
    if member in (f"operator {t}*()",f"operator {t} const*() const"):return t,n,"data",0
    if member in ("operator[](int)","operator[](int) const","operator[](unsigned int)","operator[](unsigned int) const"):
        return t,n,"index_unsigned" if "unsigned" in member else "index_signed",0
    if n==4:
        for i,k in enumerate("xyz"):
            if member==f"get_origin_{k}() const":return t,n,"origin",i
        for k in ("scale","translate"):
            if member==k+"("+", ".join([t]*3)+")":return t,n,k,0
    if t=="int":
        for verb,op in (("add","+"),("subtract","-")):
            arg=f"CL_Mat{n}<{t}> const&"
            if member==f"{verb}({arg}, {arg})" or member==f"operator{op}({arg}) const":return t,n,verb,n
            if member==f"{verb}({arg})":return t,n,verb+"_self",n
    return None

def contract(spec,ops):
    t,n,mode,m=spec
    w=TYPES[t][1];length=n*n*w
    # Return-memory storage and argument registers reflect observed AArch64
    # calling convention only, not a claim about the class's native ABI.
    dest=8 if mode in ("zero","identity","transpose","scale","translate","add","subtract") else 0
    reads={};expected={};args={};returns=None
    def cell(i,values):
        for j,value in enumerate(values):expected[i*w+j]=value
    def const(x):return list(x.to_bytes(w,"little"))
    one=struct.pack("<f" if w==4 else "<d",1.0) if t!="int" else (1).to_bytes(w,"little")
    one=list(one)
    def mem(reg,off,count):return [("mem",reg,off+j) for j in range(count)]
    def scalar(i):
        if t=="int":
            if i<(8 if dest==8 else 7):
                reg=i+(0 if dest==8 else 1);args[("x",reg)]=w
                return [("x",reg,j) for j in range(w)]
            off=(i-7)*8;reads[32]=off+w
            return mem(32,off,w)
        if i<8:
            args[("v",i)]=w
            return [("v",i,j) for j in range(w)]
        off=(i-8)*8;reads[32]=off+w;return mem(32,off,w)
    if mode=="default":
        if ops==[RET]:mode="leave_unchanged"
        else:
            mode="default_zero"
            for i in range(n*n):cell(i,const(0))
    elif mode in ("from_matrix","assign","from_array"):
        reads[1]=m*m*w
        for a in range(n):
            for b in range(n):
                cell(a*n+b,mem(1,(a*m+b)*w,w) if a<m and b<m else one if a==b else const(0))
        if mode=="assign":returns=("pointer",0)
    elif mode=="from_unsigned_bytes":
        reads[1]=n*n
        for i in range(n*n):cell(i,mem(1,i,1)+[0]*(w-1))
    elif mode=="from_components":
        for i in range(n*n):cell(i,scalar(i))
    elif mode in ("zero","identity","scale","translate"):
        for i in range(n*n):
            cell(i,one if mode!="zero" and i%(n+1)==0 else const(0))
        if mode in ("scale","translate"):
            for i in range(3):cell(i*5 if mode=="scale" else 12+i,scalar(i))
    elif mode=="transpose":
        reads[0]=length
        for a in range(n):
            for b in range(n):cell(a*n+b,mem(0,(b*n+a)*w,w))
    elif mode=="origin":
        reads[0]=length
        returns=("x" if t=="int" else "v",mem(0,(12+m)*w,w))
    elif mode in ("data","index_signed","index_unsigned"):
        returns=("pointer",0)
    elif mode in ("add","subtract","add_self","subtract_self"):
        reads[0]=reads[1]=length
        verb="sub" if mode.startswith("subtract") else "add"
        for i in range(n*n):
            cell(i,arithmetic(verb,mem(0,i*w,w),mem(1,i*w,w)))
    else:raise AssertionError(spec)
    return mode,dest,reads,args,expected,returns

def arithmetic(verb,a,b):
    # A commutative sum is normalized; subtraction retains operand order.
    x,y=tuple(a),tuple(b)
    if verb=="add":x,y=sorted((x,y),key=repr)
    return [("arith",verb,x,y,j) for j in range(4)]

def prove(row,spec):
    words=[int(w,16) for w in row["words"]]
    decoded,reason=lift.decode_body(words)
    assert not reason and [list(o) for o in decoded]==row["ops"] and len(words)*4==row["size"]
    ops=list(map(tuple,decoded))
    t,n,mode,m=spec
    w=TYPES[t][1]
    contract_mode,dest,reads,args,expected,returns=contract(spec,ops)
    if mode.startswith("index_"):
        target=("extended",0,0,1,64,"add",False,6 if mode=="index_signed" else 2,w.bit_length()-1)
        return contract_mode if ops==[target,RET] else None
    x={i:[("x",i,j) for j in range(8)] for i in range(33)}
    x[31]=[0]*8
    v={i:[("v",i,j) for j in range(16)] for i in range(32)}
    initial={i:list(value) for i,value in x.items()}
    stores={}
    def read(base,off,bits):
        count=bits//8
        if base not in reads or x[base]!=initial[base] or off<0 or off+count>reads[base]:raise ValueError("unproven source read")
        if base==dest and any(off+j in stores for j in range(count)):raise ValueError("read after write")
        return [("mem",base,off+j) for j in range(count)]
    def store(base,off,bits,values):
        count=bits//8
        if base!=dest or x[base]!=initial[base] or off<0 or off+count>n*n*w:raise ValueError("unproven store")
        for j in range(count):stores[off+j]=values[j]
    try:
        for i,op in enumerate(ops):
            kind,rd,rn,imm,width,*extra=op
            if kind=="return" and i==len(ops)-1:break
            if kind=="load":x[rd]=read(rn,imm,width)+[0]*(8-width//8)
            elif kind=="loadpair":
                a,b=read(rn,imm,width),read(rn,imm+width//8,width)
                x[rd]=a+[0]*(8-width//8);x[extra[0]]=b+[0]*(8-width//8)
            elif kind=="store":store(rn,imm,width,x[rd])
            elif kind=="storepair":
                store(rn,imm,width,x[rd]);store(rn,imm+width//8,width,x[extra[0]])
            elif kind=="const":x[rd]=list(imm.to_bytes(8,"little"))
            elif kind=="v_const" and extra==["set"]:
                v[rd]=list(imm.to_bytes(8,"little"))*(2 if width==128 else 1)
                v[rd]=v[rd][:width//8]+[0]*(16-width//8)
            elif kind=="v_mem":
                load,mode2,rt2,option,shift=extra
                if mode2 or option or shift:return None
                for j,reg in enumerate([rd] if rt2<0 else [rd,rt2]):
                    off=imm+j*width//8
                    if load:v[reg]=read(rn,off,width)+[0]*(16-width//8)
                    else:store(rn,off,width,v[reg])
            elif kind=="regop" and width==32 and extra in (["add",0,0],["sub",0,0]):
                x[rd]=arithmetic(extra[0],x[rn][:4],x[imm][:4])+[0]*4
            elif kind=="v_lane" and extra[0]==32:
                v[rd]=sum((arithmetic("sub" if extra[1] else "add",v[rn][j:j+4],v[imm][j:j+4]) for j in range(0,width//8,4)),[])+[0]*(16-width//8)
            else:return None
        if stores!=expected:return None
        if returns:
            tag,expect=returns
            if tag=="pointer":
                if x[0]!=initial[expect]:return None
            elif tag=="x":
                if x[0]!=expect+[0]*(8-w):return None
            elif v[0]!=expect+[0]*(16-w):return None
    except ValueError:return None
    return contract_mode

def pattern(seed,reg,size):
    if seed==1:return bytes(size)
    if seed==2:return bytes([255])*size
    return bytes((seed*73+reg*51+i*29+(i//7)*17)&255 for i in range(size))

def native_case(row,spec,seed,mode):
    t,n,original,m=spec;w=TYPES[t][1]
    ops=list(map(tuple,row["ops"]))
    _,dest,reads,args,expected,returns=contract(spec,ops)
    CODE=0x10000; STACK=0x70000800
    base={0:0x200080,1:0x300080,8:0x400080,32:STACK}
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    code=b"".join(int(word,16).to_bytes(4,"little") for word in row["words"])
    u.mem_map(CODE,4096);u.mem_write(CODE,code)
    for reg,addr in base.items():
        u.mem_map(addr&-4096,4096)
        u.mem_write(addr-32,bytes([0xa5])*32)
        u.mem_write(addr,pattern(seed,reg,128))
        u.mem_write(addr+128,bytes([0xa5])*32)
    ids=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(31)]
    vids=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    for reg in (0,1,8):u.reg_write(ids[reg],base[reg])
    u.reg_write(ac.UC_ARM64_REG_SP,STACK)
    u.reg_write(ids[30],CODE+len(code))
    for (kind,reg),width in args.items():
        value=int.from_bytes(pattern(seed,reg+(64 if kind=="v" else 40),width),"little")
        u.reg_write(vids[reg] if kind=="v" else ids[reg],value)
    index=seed%(n*n)
    if mode.startswith("index_"):u.reg_write(ids[1],index)
    bad=[];written=set()
    def access(uc,kind,addr,size,value,_):
        if kind==UC_MEM_WRITE:
            if not base[dest]<=addr<addr+size<=base[dest]+n*n*w:
                bad.append(("write",addr,size));uc.emu_stop()
            else:written.update(range(addr-base[dest],addr-base[dest]+size))
        elif not any(base[a]<=addr<addr+size<=base[a]+count for a,count in reads.items()):
            bad.append(("read",addr,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.emu_start(CODE,CODE+len(code),count=len(ops))
    assert not bad and written==set(expected) and u.reg_read(ac.UC_ARM64_REG_PC)==CODE+len(code),(hex(row["va"]),mode,bad,written,set(expected))
    assert u.reg_read(ac.UC_ARM64_REG_SP)==STACK
    for reg,addr in base.items():
        assert bytes(u.mem_read(addr-32,32))==bytes([0xa5])*32 and bytes(u.mem_read(addr+128,32))==bytes([0xa5])*32
        if reg!=dest:assert bytes(u.mem_read(addr,128))==pattern(seed,reg,128)
    actual=bytes(u.mem_read(base[dest],n*n*w))
    if mode.startswith("index_"):
        assert u.reg_read(ids[0])==base[0]+index*w
    elif returns:
        tag,expect=returns
        if tag=="pointer":assert u.reg_read(ids[0])==base[expect]
        else:
            value=u.reg_read(ids[0] if tag=="x" else vids[0])
            actual=value.to_bytes(w,"little")
    return actual

CPP=r"""#include "gt403/matrix_model.hpp"
#include <iostream>
#include <cstdlib>
#include <limits>
using namespace gt403::geometry;
using Bytes=std::array<std::uint8_t,128>;
Bytes pattern(unsigned seed,unsigned reg) {
    Bytes out{};
    for(unsigned i=0;i<out.size();++i)
        out[i]=seed==1?0:seed==2?255:static_cast<std::uint8_t>(seed*73+reg*51+i*29+(i/7)*17);
    return out;
}
template<class T> T scalar(unsigned seed,unsigned reg) {
    T value;auto b=pattern(seed,reg);std::memcpy(&value,b.data(),sizeof(T));return value;
}
template<class T,std::size_t N> MatrixModel<T,N> input(unsigned seed,unsigned reg) {
    MatrixModel<T,N> m;auto b=pattern(seed,reg);std::memcpy(m.cells.data(),b.data(),N*N*sizeof(T));return m;
}
template<class T,std::size_t N,std::size_t M>
bool run(unsigned mode,unsigned seed,unsigned param,const Bytes& expected) {
    using Mat=MatrixModel<T,N>;
    auto dst=input<T,N>(seed,mode==4||mode==5||mode==6||mode==7||mode==8||mode==12||mode==13?8:0);
    const auto src=input<T,M>(seed,1);
    if(mode==0)dst.leave_unchanged();
    else if(mode==1)dst=Mat::zero();
    else if(mode==2)dst=Mat::template from_matrix<M>(src);
    else if(mode==3){if(&dst.assign(src)!=&dst)return false;}
    else if(mode==4)dst=Mat::identity();
    else if(mode==5)dst=Mat::transpose(input<T,N>(seed,0));
    else if(mode==6)dst=Mat::zero();
    else if(mode==7||mode==8) {
        if constexpr(N==4) {
            std::array<T,3> a{};
            for(unsigned i=0;i<3;++i)a[i]=scalar<T>(seed,i+(std::is_same<T,std::uint32_t>::value?40:64));
            dst=mode==7?Mat::scale(a):Mat::translate(a);
        } else return false;
    } else if(mode==9) {
        if(dst.data()!=dst.cells.data())return false;
    } else if(mode==10) {
        if(&dst.at_valid_index(seed%(N*N))!=dst.cells.data()+seed%(N*N))return false;
    } else if(mode==11) {
        if constexpr(N==4) {
            auto a=dst.origin(param);return std::memcmp(&a,expected.data(),sizeof(T))==0;
        } else return false;
    } else if(mode>=12&&mode<=15) {
        if constexpr(std::is_same<T,std::uint32_t>::value) {
            dst=Mat::combine(input<T,N>(seed,0),input<T,N>(seed,1),mode==13||mode==15);
        } else return false;
    } else if(mode==16) {
        dst=Mat::from_array(input<T,N>(seed,1).cells);
    } else if(mode==17) {
        if constexpr(std::is_same<T,std::uint32_t>::value) {
            std::array<std::uint8_t,N*N> bytes{};auto b=pattern(seed,1);std::memcpy(bytes.data(),b.data(),N*N);
            dst=Mat::from_unsigned_bytes(bytes);
        } else return false;
    } else if(mode==18) {
        std::array<T,N*N> values{};
        for(unsigned i=0;i<N*N;++i) {
            if constexpr(std::is_same<T,std::uint32_t>::value) {
                if(i<7)values[i]=scalar<T>(seed,41+i);
                else {auto b=pattern(seed,32);std::memcpy(&values[i],b.data()+(i-7)*8,sizeof(T));}
            } else {
                if(i<8)values[i]=scalar<T>(seed,64+i);
                else {auto b=pattern(seed,32);std::memcpy(&values[i],b.data()+(i-8)*8,sizeof(T));}
            }
        }
        dst=Mat::from_array(values);
    } else return false;
    return std::memcmp(dst.cells.data(),expected.data(),N*N*sizeof(T))==0;
}
void check(bool ok,std::uint64_t va,unsigned seed) {
    if(!ok){std::cerr<<"matrix semantic mismatch "<<std::hex<<va<<" case "<<seed<<"\n";std::exit(1);}
}
int main() {
"""
MODES={"leave_unchanged":0,"default_zero":1,"from_matrix":2,"assign":3,"identity":4,"transpose":5,"zero":6,
       "scale":7,"translate":8,"data":9,"index_signed":10,"index_unsigned":10,"origin":11,
       "add":12,"subtract":13,"add_self":14,"subtract_self":15,"from_array":16,"from_unsigned_bytes":17,"from_components":18}
def generate(leaf,catalog,semantic,out,verify):
    report=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={x["va"]:x["native_cases_passed"] for x in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r["name"] for r in csv.DictReader(f,delimiter="\t")}
    with semantic.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];counts=collections.Counter();rejected=collections.Counter();cases=0
    with (out/"matrix-fixtures.cpp").open("w") as cpp:
        cpp.write(CPP)
        for row in sorted(rows,key=lambda x:x["va"]):
            va=row["va"];spec=identify(names[va])
            if not spec or oracle[va]!=2:continue
            if va in existing and not existing[va].startswith("MatrixModel<"):continue
            mode=prove(row,spec)
            if mode is None:rejected[spec[2]]+=1;continue
            t,n,_,m=spec
            model=f"MatrixModel<{t},{n}>::{mode}"
            if mode in ("from_matrix","assign"):model+=f"<{m}>"
            if mode=="origin":model+=f"<{m}>"
            seeds=range(n*n) if mode.startswith("index_") else range(4)
            for seed in seeds:
                result=native_case(row,spec,seed,mode)
                want="Bytes{"+",".join(str(x) for x in result)+"}"
                cpp.write(f"    check(run<{TYPES[t][0]},{n},{m if mode in ('from_matrix','assign') else n}>({MODES[mode]},{seed},{m},{want}),0x{va:x}ULL,{seed});\n")
                cases+=1
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=names[va],
                exact_words_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])).hexdigest(),native_cases=len(seeds)))
            counts[mode]+=1
        cpp.write(f'    std::cout<<"{cases} matrix semantic/native cases passed\\n";\n}}\n')
    assert len(accepted)>=50 and len({r["elf_va"] for r in accepted})==len(accepted)
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={a:m for a,m in existing.items() if m.startswith("MatrixModel<")}
    for name,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("matrix-evidence.tsv",list(accepted[0]))):
        with (out/name).open("w",newline="") as f:
            writer=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");writer.writeheader();writer.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=cases,models=dict(counts),rejected=dict(rejected),classification="candidate_until_compiled_semantic_replay_pass")
    (out/"matrix-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","semantic","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.leaf,a.catalog,a.semantic,a.out,a.verify_promoted)
