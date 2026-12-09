#include "gt403/library_state.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::library_state;
static const LibraryStateModel models[]={
#include "library-state.inc"
};
using Bytes=std::array<unsigned char,256>;
Bytes decode(const std::string& s){
    if(s.size()!=512)throw std::runtime_error("fixture byte count");
    Bytes out{};
    auto nibble=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::runtime_error("hex digit");};
    for(unsigned i=0;i<out.size();++i)out[i]=static_cast<unsigned char>(16*nibble(s[2*i])+nibble(s[2*i+1]));
    return out;
}
struct FixtureMemory final:Memory {
    Bytes data{};
    std::set<unsigned> reads,writes;
    Word load(Word a) override {
        if(a>248)throw std::runtime_error("load");
        Word v=0;for(unsigned i=0;i<8;++i){reads.insert(a+i);v|=Word(data[a+i])<<(8*i);}return v;
    }
    void store(Word a,Word v) override {
        if(a>248)throw std::runtime_error("store");
        for(unsigned i=0;i<8;++i){writes.insert(a+i);data[a+i]=static_cast<unsigned char>(v>>(8*i));}
    }
};
int main(int argc,char** argv){
    if(argc!=2)return 1;
    try{
        std::ifstream f(argv[1]);std::string tag,a,b;
        if(!(f>>tag)||tag!="gt403-library-state-v1")throw std::runtime_error("schema");
        f>>std::hex;std::set<std::pair<Word,Word>> seen;
        while(f>>tag&&tag=="case"){
            Word va,seed,owner,source;
            if(!(f>>va>>seed>>owner>>source>>a>>b)||seed>=8||!seen.emplace(va,seed).second)throw std::runtime_error("case");
            auto it=std::find_if(std::begin(models),std::end(models),[&](const auto& m){return m.va==va;});
            if(it==std::end(models))throw std::runtime_error("address");
            FixtureMemory m;m.data=decode(a);
            it->apply(m,owner,source);
            std::set<unsigned> reads,writes;
            unsigned length=it->rule==Rule::job_step_copy?40:32;
            unsigned dest=owner+(it->rule==Rule::job_step_copy?96:0);
            for(unsigned i=0;i<length;++i){writes.insert(dest+i);if(it->rule!=Rule::deque_zero)reads.insert(source+i);}
            if(m.data!=decode(b)||m.reads!=reads||m.writes!=writes)throw std::runtime_error(std::string(it->native_symbol)+": native fixture mismatch");
        }
        Word n=0;if(tag!="end"||!(f>>n)||n!=seen.size()||n!=8*std::size(models)||f>>tag)throw std::runtime_error("count");
        std::cout<<std::dec<<n<<" compiled library state semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
