#include "gt403/relational_query.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RelationalQueryModel;
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-relational-query-v1")return 2;
    f>>std::hex;
    std::uint64_t va,seed,nullable,cond,width,a,b,fieldwidth,fallback,result,flags;
    std::map<std::uint64_t,std::set<std::uint64_t>> seen;
    std::size_t count=0;
    while(f>>va>>seed>>nullable>>cond>>width>>a>>b>>fieldwidth>>fallback>>result>>flags){
        if(seed>=16||nullable>1||cond>=14||!seen[va].insert(seed).second)return 2;
        auto actual=nullable?nullable_field(a,b,fieldwidth,fallback):word_relation(a,b,width,cond);
        auto status=comparison_flags(a,nullable?0:b,width);
        if(actual!=result||status!=flags){std::cerr<<"query mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++count;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=16)return 2;
    std::cout<<count<<" independent native/compiled relational query cases passed\n";
}
