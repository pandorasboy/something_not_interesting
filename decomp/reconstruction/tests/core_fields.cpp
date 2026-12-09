#include "gt403/core_fields.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::core_fields;
struct FixtureMemory final : Memory {
    Bytes writes;
    Word load(Word address,unsigned size) const override {
        Word value=0;
        for(unsigned i=0;i<size;++i) {
            const Word a=address+i;
            const auto it=writes.find(a);
            const auto b=it==writes.end()?static_cast<std::uint8_t>(a^(a>>8)^0x5a):it->second;
            value|=Word(b)<<(8*i);
        }
        return value;
    }
    void store(Word address,unsigned size,Word value) override {
        for(unsigned i=0;i<size;++i) writes[address+i]=static_cast<std::uint8_t>(value>>(8*i));
    }
};
static const Model models[]={
#include "core-fields.inc"
};
template<class T> void get(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);
        std::string tag,mode;
        get(f,tag);get(f,mode);
        if(tag!="gt403-core-fields-v1"||(mode!="read"&&mode!="write"))throw std::runtime_error("schema");
        f>>std::hex;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            get(f,tag);
            if(tag=="end") {
                Word n=0;get(f,n);
                if(n!=seen.size()||n!=2*std::size(models)||f>>tag)throw std::runtime_error("count");
                break;
            }
            if(tag!="case")throw std::runtime_error("tag");
            Word va=0,seed=0,owner=0,arg=0,vector=0,expected=0,n=0;
            get(f,va);get(f,seed);get(f,owner);get(f,arg);get(f,vector);get(f,expected);get(f,n);
            if(seed>1||!seen.emplace(va,seed).second||n>8)throw std::runtime_error("case");
            Bytes writes;
            for(Word i=0;i<n;++i) {
                Word addr=0;unsigned byte=0;get(f,addr);get(f,byte);
                if(byte>255||!writes.emplace(addr,static_cast<std::uint8_t>(byte)).second)throw std::runtime_error("write");
            }
            const auto it=std::lower_bound(std::begin(models),std::end(models),va,[](const Model& m,Word a){return m.va<a;});
            if(it==std::end(models)||it->va!=va)throw std::runtime_error("unknown address");
            FixtureMemory mem;
            if(mode=="read") {
                if(it->read(mem,owner,arg)!=expected)throw std::runtime_error(std::string(it->name)+": return mismatch");
            } else it->write(mem,owner,arg,vector);
            if(mem.writes!=writes)throw std::runtime_error(std::string(it->name)+": write mismatch");
        }
        std::cout<<std::dec<<seen.size()<<" compiled core "<<mode<<" semantic/native cases passed\n";
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
