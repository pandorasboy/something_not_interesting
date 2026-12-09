#include "gt403/immutable_properties.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::properties;
static const ImmutablePropertyModel models[]={
#include "immutable-properties.inc"
};
void require(bool v){if(!v)throw std::runtime_error("immutable property mismatch");}
int main(int argc,char** argv){
    require(argc==2);
    std::ifstream in(argv[1]);
    std::string tag;
    require(bool(in>>tag)&&tag=="gt403-immutable-properties-v1");
    std::map<std::uint64_t,const ImmutablePropertyModel*> by_va;
    for(const auto& model:models)require(by_va.emplace(model.elf_va,&model).second);
    std::set<std::pair<std::uint64_t,unsigned>> seen;
    while(in>>tag){
        if(tag=="end"){
            unsigned n;require(bool(in>>std::hex>>n)&&n==seen.size()&&n==2*by_va.size());
            require(!(in>>tag));std::cout<<std::dec<<n<<" native-backed immutable property cases passed\n";return 0;
        }
        require(tag=="case");
        std::uint64_t va;unsigned seed,n;std::string value;
        require(bool(in>>std::hex>>va>>seed>>value>>n)&&seed<2&&seen.emplace(va,seed).second);
        const auto& m=*by_va.at(va);
        std::map<unsigned,std::uint8_t> expected,actual;
        for(unsigned i=0;i<n;++i){unsigned k,b;require(bool(in>>k>>b)&&b<256&&expected.emplace(k,b).second);}
        std::array<std::uint8_t,16> result{};
        auto store_word=[&](unsigned at,std::uint32_t w){for(unsigned j=0;j<4;++j)result[at+j]=std::uint8_t(w>>(8*j));};
        if(m.rule==ImmutableRule::scalar){
            auto f=m.scalar();std::uint32_t bits;std::memcpy(&bits,&f,4);store_word(0,bits);
        }else if(m.rule==ImmutableRule::pair){
            auto pair=m.pair();store_word(0,pair[0]);store_word(4,pair[1]);
            for(unsigned i=0;i<8;++i)actual[i]=result[i];
        }else{
            // Check that an unrelated field survives the initialization.
            actual[255]=0x9b;m.initialize(actual);require(actual.at(255)==0x9b);actual.erase(255);
            for(unsigned i=0;i<m.size;++i)result[i]=actual.at(m.offset+i);
        }
        require(actual==expected&&value.size()==2*m.size);
        for(unsigned i=0;i<m.size;++i)require(result[i]==std::stoul(value.substr(2*i,2),nullptr,16));
    }
    return 1;
}
