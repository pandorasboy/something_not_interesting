#!/usr/bin/env python3
"""Emit exact native-derived inputs/results and a compact compiled C++ runner.

The compiled C++ test compares every captured integer register, NZCV and
every written memory byte/address against Unicorn output, not against
Python simulation. The memory model's initial bytes match the oracle.
"""
import pathlib

class FixtureWriter:
    def __init__(self,path):
        self.f=path.open("w",encoding="ascii")
        self.f.write("gt403-native-fixtures-v5\n")
        self.count=0
        self.prefix_count=0

    def add(self,va,seed,initial,initial_flags,vectors,native,code_base):
        def halves(values):return [part for x in values for part in (x&((1<<64)-1),x>>64)]
        values=[va,seed,int(native["exhausted"]),code_base,initial_flags,*initial,*halves(vectors),native["nzcv"],*native["registers"],*halves(native["vectors"]),len(native["writes"])]
        for addr,byte in native["writes"]:
            values.extend((addr,byte))
        self.f.write("case "+" ".join(f"{v:x}" for v in values)+"\n")
        self.count+=1
        self.prefix_count+=int(native["exhausted"])

    def finish(self,expected,prefixes):
        if self.count!=expected+prefixes or self.prefix_count!=prefixes:
            raise ValueError("native fixture count mismatch")
        self.f.write(f"end {expected:x} {prefixes:x}\n")
        self.f.close()

CPP=r"""#include "leaf.hpp"
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <stdexcept>
#include <utility>
using namespace gt403::leaf;
using Word=std::uint64_t;
struct NativeMemory final : Memory {
    std::map<Word,std::uint8_t> data;
    Word load(Word address,unsigned bytes) override {
        Word result=0;
        for(unsigned j=0;j<bytes;++j) {
            const auto a=address+j;
            const auto it=data.find(a);
            const auto value=it==data.end()?static_cast<std::uint8_t>(a^(a>>8)^0x5a):it->second;
            result|=static_cast<Word>(value)<<(8*j);
        }
        return result;
    }
    void store(Word address,unsigned bytes,Word value) override {
        for(unsigned j=0;j<bytes;++j)data[address+j]=static_cast<std::uint8_t>(value>>(8*j));
    }
};
struct Entry { Word va; Function run; };
static const Entry dispatch[]={
"""
TAIL=r"""};
template<class T>
void read(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("truncated or invalid fixture");
}
int main(int argc,char** argv) {
    if(argc!=2){std::cerr<<"usage: native-runner native-fixtures.txt\n";return 1;}
    try {
        std::ifstream f(argv[1]);
        std::string tag;
        read(f,tag);
        if(tag!="gt403-native-fixtures-v5")throw std::runtime_error("unknown native fixture schema");
        f>>std::hex;
        Word passed=0,prefixes=0;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            read(f,tag);
            if(tag=="end") {
                Word expected=0,expected_prefixes=0;
                read(f,expected);read(f,expected_prefixes);
                if(!passed||passed!=expected||prefixes!=expected_prefixes||f>>tag)throw std::runtime_error("native fixture count or trailing content mismatch");
                break;
            }
            if(tag!="case")throw std::runtime_error("invalid fixture tag");
            Word va=0,seed=0,budget_status=0;
            Registers state,expected;
            read(f,va);read(f,seed);read(f,budget_status);
            if(budget_status>1)throw std::runtime_error("invalid budget status");
            if(seed>1||!seen.emplace(va,seed).second)throw std::runtime_error("duplicate or unknown fixture seed");
            read(f,state.code_base);expected.code_base=state.code_base;
            read(f,state.nzcv);
            for(auto& x:state.x)read(f,x);
            for(auto& v:state.v)for(auto& x:v)read(f,x);
            read(f,expected.nzcv);
            for(auto& x:expected.x)read(f,x);
            for(auto& v:expected.v)for(auto& x:v)read(f,x);
            if(state.nzcv>15||expected.nzcv>15||state.x[31]||expected.x[31])
                throw std::runtime_error("invalid native integer state");
            Word count=0;
            read(f,count);
            if(count>65536)throw std::runtime_error("invalid native write count");
            std::map<Word,std::uint8_t> expected_memory;
            for(Word i=0;i<count;++i) {
                Word address=0;
                unsigned byte=0;
                read(f,address);read(f,byte);
                if(byte>255||!expected_memory.emplace(address,static_cast<std::uint8_t>(byte)).second)
                    throw std::runtime_error("invalid written-byte record");
            }
            const auto it=std::lower_bound(std::begin(dispatch),std::end(dispatch),va,
                [](const Entry& entry,Word address){return entry.va<address;});
            if(it==std::end(dispatch)||it->va!=va)throw std::runtime_error("unknown function address");
            NativeMemory memory;
            bool exhausted=false;
            try { it->run(state,memory); }
            catch(const ExecutionBudgetExceeded&) { exhausted=true; }
            if(exhausted!=static_cast<bool>(budget_status)||state.code_base!=expected.code_base||state.x!=expected.x||state.v!=expected.v||state.nzcv!=expected.nzcv||memory.data!=expected_memory) {
                std::cerr<<"compiled C++/native mismatch at "<<std::hex<<va<<" case "<<seed<<"\n";
                return 1;
            }
            if(exhausted)++prefixes; else ++passed;
        }
        std::cerr<<std::dec<<prefixes<<" direct native/compiled C++ budget prefix cases passed\n";
        std::cout<<std::dec<<passed<<" direct native/compiled C++ fixture cases passed\n";
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<"\n";
        return 1;
    }
}
"""

def write_runner(rows,path):
    with path.open("w",encoding="ascii") as f:
        f.write(CPP)
        addresses=sorted(r["va"] for r in rows)
        if len(set(addresses))!=len(addresses):
            raise ValueError("duplicate native manifest address")
        for va in addresses:
            f.write(f"    {{0x{va:x}ULL,fn_{va:08x}}},\n")
        f.write(TAIL)
