#include "gt403/ordered_tree_string_position.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
using namespace gt403::OrderedTreeStringPosition;
int main(int argc,char** argv){
    try{
        if(argc!=3)return 1;
        std::ifstream f(argv[1]);std::string line;
        if(!std::getline(f,line)||line!="gt403-ordered-tree-string-position-v1")return 2;
        std::map<U,std::set<U>> seen;std::size_t cases=0;
        while(std::getline(f,line)){
            std::istringstream s(line);s>>std::hex;
            auto next=[&](){U x;if(!(s>>x))throw std::runtime_error("truncated");return x;};
            auto readString=[&](){U p=next(),n=next();if(n>32)throw std::runtime_error("length");Bytes b;for(U i=0;i<n;++i){U c=next();if(c>255)throw std::runtime_error("byte");b.push_back(std::uint8_t(c));}return std::make_pair(p,b);};
            U va=next(),seed=next(),kind=next(),obj=next(),key=next(),root=next(),end=next(),hint=next(),n=next();
            if(seed>=32||kind>1||n>7||!seen[va].insert(seed).second)return 3;
            auto query=readString();std::map<U,StringNode> nodes;
            for(U i=0;i<n;++i){U v=next(),l=next(),r=next();auto k=readString();if(!nodes.emplace(v,StringNode{l,r,k.first,k.second}).second)return 4;}
            auto got=LocateString(kind,obj,key,root,end,hint,query.first,query.second,nodes);
            std::array<U,2> want{next(),next()};U count=next();
            if(want!=got.pair||count!=got.events.size()){std::cerr<<std::hex<<va<<" seed "<<seed<<" expected "<<got.pair[0]<<","<<got.pair[1]<<" events "<<got.events.size()<<" native "<<want[0]<<","<<want[1]<<" events "<<count<<"\n";return 5;}
            for(const auto& ev:got.events){
                Event actual{};for(auto& x:actual)x=next();
                // Optimizer may compare in reverse direction and negate or
                // invert the result. Preserve exact length and opposite sign.
                Event rev{ev[1],ev[0],ev[2],std::uint32_t(0-std::uint32_t(ev[3]))};
                if(actual!=ev&&actual!=rev){std::cerr<<std::hex<<va<<" seed "<<seed<<" memcmp mismatch\n";return 6;}
            }
            U extra;if(s>>extra)return 7;++cases;
        }
        if(seen.size()!=std::stoull(argv[2]))return 8;
        for(const auto& kv:seen)if(kv.second.size()!=32)return 9;
        std::cout<<"models="<<seen.size()<<" comparisons="<<cases<<"\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 10;}
}
