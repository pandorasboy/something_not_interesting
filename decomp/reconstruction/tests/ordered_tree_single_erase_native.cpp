#include "gt403/ordered_tree_single_erase.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <set>
#include <vector>
#include <stdexcept>
using namespace gt403::OrderedTreeSingleEraseModel;
int main(int argc,char** argv){
    try{
        if(argc!=3)throw std::runtime_error("usage: fixtures expected-roots");
        std::ifstream in(argv[1]);std::string line;
        if(!std::getline(in,line)||line!="gt403-ordered-tree-single-erase-v1")throw std::runtime_error("header");
        std::set<std::pair<U,U>> seen;std::map<U,std::size_t> roots;
        while(std::getline(in,line)){
            std::istringstream ss(line);ss>>std::hex;
            auto next=[&](){U x;if(!(ss>>x))throw std::runtime_error("truncated fixture");return x;};
            U va=next(),seed=next(),obj=next(),z=next(),destroy=next(),count=next();
            if(seed>=32||count<1||count>7||!seen.emplace(va,seed).second)throw std::runtime_error("root/seed/count");
            State s;std::vector<U> order;
            for(U i=0;i<=count;++i){
                U p=next();Bytes b{};
                for(auto& c:b){U v=next();if(v>255)throw std::runtime_error("byte");c=std::uint8_t(v);}
                if(!s.emplace(p,b).second)throw std::runtime_error("duplicate region");
                order.push_back(p);
            }
            if(order[0]!=obj||!s.count(z)||z==obj||load(s.at(obj),40)!=count)throw std::runtime_error("fixture domain");
            auto event=erase(s,obj,z,destroy);
            for(U x:event)if(next()!=x)throw std::runtime_error("destroy event");
            for(U p:order)for(U x:s.at(p))if(next()!=x){
                std::cerr<<std::hex<<"mismatch root "<<va<<" seed "<<seed<<" region "<<p<<'\n';return 1;
            }
            std::string extra;if(ss>>extra)throw std::runtime_error("trailing data");
            ++roots[va];
        }
        if(roots.size()!=std::stoul(argv[2]))throw std::runtime_error("root count");
        for(auto kv:roots)if(kv.second!=32)throw std::runtime_error("incomplete seed coverage");
        std::cout<<"models="<<roots.size()<<" comparisons="<<seen.size()<<'\n';
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
