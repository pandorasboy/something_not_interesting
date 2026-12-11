#include "gt403/json_index.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace gt403::JsonIndexModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-json-index-v1")return 2;
    constexpr std::array<U,6> roots={0xf1410c,0xf14184,0xf14298,0xf141fc,0xf13ef8,0xf13f18};
    std::array<U,6> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()!=8||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32||v[3]>1||v[4]>24)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        Result r{};
        switch(k){
            case 0:r=DefaultIndex(v[5]);break;
            case 1:r=DefaultKey();break;
            case 2:r=ArrayIndex(v[4],v[5]);break;
            case 3:r=EmptyObjectKey();break;
            case 4:r=DispatchIndex(v[3]!=0,v[4],v[5]);break;
            case 5:r=DispatchKey(v[3]!=0);break;
        }
        if(!std::equal(r.begin(),r.end(),v.begin()+6)){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent json-index models, "<<total<<" native/compiled comparisons\n";
}
