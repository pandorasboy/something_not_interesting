#include "gt403/leaf_family.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::LeafFamilyModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-leaf-family-v1")return 2;
    f>>std::hex;
    std::uint64_t va,seed,rule,off,width,frame,spills,owner,value,replacement,expected,stored;
    std::map<std::uint64_t,std::set<std::uint64_t>> seen;
    std::size_t count=0;
    while(f>>va>>seed>>rule>>off>>width>>frame>>spills>>owner>>value>>replacement>>expected>>stored){
        if(seed>=8||rule>4||!seen[va].insert(seed).second||off>16384||spills>2||(frame!=0&&frame!=16))return 2;
        std::uint64_t actual=0,final_word=0;
        switch(rule){
        case 0:allocator_no_object_write();actual=owner;break;
        case 1:actual=iterator_identity(owner);break;
        case 2:actual=field_address(owner,off);break;
        case 3:{
            std::array<std::uint8_t,8> bytes{};
            for(unsigned j=0;j<8;++j)bytes[j]=static_cast<std::uint8_t>(value>>(8*j));
            actual=field_value(bytes,width);break;
        }
        case 4:{
            std::atomic<std::uint64_t> word{value};
            actual=exchange(word,replacement);final_word=word.load();break;
        }
        }
        if(actual!=expected||final_word!=stored){std::cerr<<"family mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++count;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=8)return 2;
    std::cout<<count<<" independent native/compiled leaf family cases passed\n";
}
