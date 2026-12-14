#include "gt403/container_frontier.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ContainerFrontier;
int main(int argc,char** argv){
    if(argc!=4)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-container-frontier-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,kind;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))throw std::runtime_error("truncated");};
    auto words=[&](U n){Words v(n);read(v);return v;};
    auto targets=[&](){U n,k,v;if(!(f>>n)||n<1||n>4)throw std::runtime_error("targets");Targets t;for(U i=0;i<n;++i)if(!(f>>k>>v)||!v||!t.emplace(k,v).second)throw std::runtime_error("target");return t;};
    try{
        while(f>>va){
            if(!(f>>seed>>kind)||seed>=32||kind!=std::stoull(argv[3])||!seen[va].insert(seed).second)return 3;
            Result got;
            if(kind==0){auto v=words(3);got=Delete(v[0],targets());}
            else if(kind==1){auto v=words(1);auto d=words(64),s=words(64),g=words(16),a=words(24);got=Cache(v[0],d,s,g,a,targets());}
            else if(kind==2){auto v=words(3);auto b=words(5),i=words(4),l=words(4);got=Destroy(v[0],v[1],v[2],b,i,l,targets());}
            else if(kind==3){auto v=words(5);if(!v[0]||v[0]>512||v[1]>64)return 4;auto o=words(10),m=words(v[1]),before=words(v[0]),src=words(v[0]),supplied=words(v[0]);got=Push(v[0],v[1],v[2],v[3],v[4],o,m,supplied,targets());}
            else return 5;
            if(words(got.output.size())!=got.output){std::cerr<<std::hex<<va<<" output "<<seed<<"\n";return 6;}
            U n;if(!(f>>n)||n!=got.events.size())return 7;
            for(const auto& e:got.events){Event expected{};read(expected);if(e!=expected)return 8;}
        }
        if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 9;
        for(const auto& item:seen)if(item.second.size()!=32)return 10;
        std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 11;}
}
