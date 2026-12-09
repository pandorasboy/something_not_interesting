#include "gt403/nonowning_helpers.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
using namespace gt403::helpers;
static const NonOwningHelperModel models[]={
#include "nonowning-helpers.inc"
};
template<class T> void get(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);
        std::string tag;
        get(f,tag);
        if(tag!="gt403-nonowning-helpers-v1")throw std::runtime_error("schema");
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
            Word va=0,seed=0,argument=0,stored=0,expected=0;
            get(f,va);get(f,seed);get(f,argument);get(f,stored);get(f,expected);
            if(seed>1||!seen.emplace(va,seed).second)throw std::runtime_error("case");
            const auto it=std::lower_bound(std::begin(models),std::end(models),va,[](const NonOwningHelperModel& m,Word a){return m.va<a;});
            if(it==std::end(models)||it->va!=va)throw std::runtime_error("unknown address");
            if(it->read(argument,stored)!=expected)throw std::runtime_error(std::string(it->native_symbol)+": return mismatch");
        }
        std::cout<<std::dec<<seen.size()<<" compiled non-owning helper semantic/native cases passed\n";
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
