#include "gt403/avatar_properties.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <utility>
using namespace gt403::avatar;
using Word=std::uint64_t;
static constexpr AvatarPropertyModel properties[]={
#include "avatar-properties.inc"
};
template<class T> void read(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid property fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);
        std::string tag;
        read(f,tag);
        if(tag!="gt403-avatar-properties-v1")throw std::runtime_error("invalid schema");
        f>>std::hex;
        Word passed=0;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            read(f,tag);
            if(tag=="end") {
                Word count=0;read(f,count);
                if(count!=passed||count!=12*std::size(properties)||f>>tag)throw std::runtime_error("fixture count mismatch");
                break;
            }
            if(tag!="case")throw std::runtime_error("invalid tag");
            Word va=0,seed=0;
            RenderOwnerFields owner;
            RenderDataFields data;
            unsigned flag=0,present=0;
            std::uint32_t argument=0,expected=0,result=0;
            read(f,va);read(f,seed);
            if(seed>=12||!seen.emplace(va,seed).second)throw std::runtime_error("invalid case identity");
            read(f,owner.word8);read(f,owner.word32);read(f,owner.word36);read(f,argument);
            read(f,flag);read(f,data.word7372);read(f,present);read(f,expected);
            if(flag>255||present>1)throw std::runtime_error("invalid inputs");
            data.byte7230=static_cast<std::uint8_t>(flag);
            const auto it=std::lower_bound(std::begin(properties),std::end(properties),va,
                [](const AvatarPropertyModel& a,Word b){return a.elf_va<b;});
            if(it==std::end(properties)||it->elf_va!=va)throw std::runtime_error("unknown native address");
            if(it->rule==Rule::constant_word)result=it->word();
            else if(it->rule==Rule::constant_float) {
                const auto x=it->scalar();
                std::memcpy(&result,&x,sizeof(result));
            } else result=it->predicate(owner,present?&data:nullptr,argument);
            if(result!=expected) {
                std::cerr<<"native property mismatch at "<<std::hex<<va<<" case "<<seed<<" "<<it->native_symbol<<"\n";
                return 1;
            }
            ++passed;
        }
        std::cout<<std::dec<<passed<<" avatar property semantic/native cases passed\n";
    } catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
