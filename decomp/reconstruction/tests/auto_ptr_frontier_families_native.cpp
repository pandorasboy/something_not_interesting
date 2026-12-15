#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using W=std::uint64_t;
using V=std::vector<W>;
int main(int argc,char**argv){
    if(argc!=3)return 1;
    const unsigned lane=static_cast<unsigned>(std::stoul(argv[2]));
    if(lane>=3)return 2;
    std::ifstream f(argv[1]);std::string line;std::getline(f,line);
    if(line!="gt403-auto-ptr-frontier-v1")return 3;
    std::map<W,std::set<W>> roots;unsigned count=0;
    while(std::getline(f,line)){
        std::istringstream s(line);s>>std::hex;W root,seed,kind,old,requested,target,free_target;
        if(!(s>>root>>seed>>kind>>old>>requested>>target>>free_target)||kind!=lane||seed>=32||!roots[root].insert(seed).second||!target||(kind==0)!=(free_target!=0))return 4;
        W final=kind==2?old:requested;V expect={final,0};
        if(old&&(kind==2||old!=requested)){
            if(kind==0)expect={final,2,0,target,old,1,free_target,old};
            else expect={final,1,2,target,old};
        }
        V actual;W x;while(s>>x)actual.push_back(x);
        if(actual!=expect){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 5;}
        ++count;
    }
    const unsigned max_roots[]={19,18,17};
    if(roots.empty()||roots.size()>max_roots[lane]||count!=roots.size()*32)return 6;
    for(const auto& item:roots)if(item.second.size()!=32)return 7;
    std::cout<<roots.size()<<" roots, "<<count<<" native/C++ comparisons passed\n";
}
