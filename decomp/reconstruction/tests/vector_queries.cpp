#include "gt403/vector_queries.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
using namespace gt403::vectors;
static const VectorQueryModel models[]={
#include "vector-queries.inc"
};
struct FixtureMemory final : Memory {
    Word owner{},argument{};
    unsigned size{},dimensions{};
    std::array<Word,4> a{},b{};
    Word read_a{},read_b{};
    Word load(Word address,unsigned bytes) override {
        if(bytes!=size)throw std::runtime_error("component width");
        for(unsigned i=0;i<2;++i) {
            const auto base=i?argument:owner;
            if(address>=base&&address-base<dimensions*size&&(address-base)%size==0) {
                const auto offset=address-base;
                (i?read_b:read_a)|=((Word(1)<<bytes)-1)<<offset;
                return (i?b:a)[offset/size];
            }
        }
        throw std::runtime_error("outside vector read domain");
    }
};
template<class T> void get(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);std::string tag;
        get(f,tag);if(tag!="gt403-vector-queries-v1")throw std::runtime_error("schema");
        f>>std::hex;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            get(f,tag);
            if(tag=="end") {
                Word n=0;get(f,n);
                if(n!=seen.size()||n!=12*std::size(models)||f>>tag)throw std::runtime_error("count");
                break;
            }
            if(tag!="case")throw std::runtime_error("tag");
            Word va=0,seed=0,result=0,read_a=0,read_b=0;
            FixtureMemory memory;
            get(f,va);get(f,seed);get(f,memory.owner);get(f,memory.argument);
            for(auto& x:memory.a)get(f,x);
            for(auto& x:memory.b)get(f,x);
            get(f,result);get(f,read_a);get(f,read_b);
            if(seed>=12||!seen.emplace(va,seed).second)throw std::runtime_error("case");
            const auto it=std::find_if(std::begin(models),std::end(models),[&](const VectorQueryModel& m){return m.va==va;});
            if(it==std::end(models))throw std::runtime_error("unknown address");
            memory.size=it->component_bytes;memory.dimensions=it->dimensions;
            if(it->read(memory,memory.owner,memory.argument)!=result||memory.read_a!=read_a||memory.read_b!=read_b)
                throw std::runtime_error(std::string(it->native_symbol)+": native query mismatch");
        }
        std::cout<<std::dec<<seen.size()<<" compiled vector query semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
