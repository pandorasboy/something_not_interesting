#include "gt403/bounded_intrinsic.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BoundedIntrinsicModel;
static Bytes decode(const std::string& text){
    if(text.size()!=1024)throw std::invalid_argument("fixture buffer");
    Bytes b;for(std::size_t i=0;i<text.size();i+=2)b.push_back(static_cast<std::uint8_t>(std::stoul(text.substr(i,2),nullptr,16)));
    return b;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||(magic!="gt403-bounded-geometry-v1"&&magic!="gt403-bounded-bytes-v1"))return 2;
    const bool geometry=magic=="gt403-bounded-geometry-v1";
    f>>std::hex;
    Word va,seed;std::map<Word,std::set<Word>> seen;std::size_t total=0;
    while(f>>va>>seed){
        if(!va||seed>=64||!seen[va].insert(seed).second)return 2;
        Word actual=0,expected=0;
        if(geometry){
            Word kind,width,count,lanes,distance,fpsr;Lanes a{},b{};
            if(!(f>>kind>>width>>count>>lanes>>distance)||kind>2||count<lanes||count>4||distance>1)return 2;
            for(auto& x:a)if(!(f>>x))return 2;
            for(auto& x:b)if(!(f>>x))return 2;
            if(!(f>>expected>>fpsr)||(fpsr!=0&&fpsr!=16))return 2;
            actual=norm(a,b,kind,width,lanes,distance);
        }else{
            Word mode,a,b,n,value;std::string input,output;
            if(!(f>>mode>>a>>b>>n>>value>>expected>>input>>output)||mode>5||n>64)return 2;
            auto mem=decode(input);const auto wanted=decode(output);
            actual=bytes(mode,a,b,n,value,mem);
            if(mem!=wanted){std::cerr<<"byte span mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        }
        if(actual!=expected){std::cerr<<"intrinsic result mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 2;
    for(const auto& p:seen)if(p.second.size()!=64)return 2;
    std::cout<<total<<" independent native/compiled bounded intrinsic cases passed\n";
}
