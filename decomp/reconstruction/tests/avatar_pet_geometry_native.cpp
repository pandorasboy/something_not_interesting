#include "gt403/avatar_pet_geometry.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
int main(int argc,char** argv) {
    using M=gt403::AvatarPetGeometryModel;
    using U=M::U;
    if(argc!=3)return 1;
    std::ifstream in(argv[1]);std::string line;
    if(!std::getline(in,line)||line!="gt403-avatar-pet-geometry-v1")return 2;
    std::set<std::pair<U,U>> keys;std::set<U> roots;std::size_t cases=0;
    while(std::getline(in,line)) {
        std::istringstream s(line);s>>std::hex;
        std::array<U,35> a{};for(auto& x:a)if(!(s>>x))return 3;
        if(!keys.emplace(a[0],a[1]).second||a[1]>=64)return 4;
        roots.insert(a[0]);auto out=M::evaluate(a);
        U x=0,y=0,n=0;if(!(s>>x>>y>>n)||x!=M::bits(out.position.x)||y!=M::bits(out.position.y)||n!=out.events.size()) {
            std::cerr<<std::hex<<a[0]<<" seed="<<a[1]<<" expected="<<M::bits(out.position.x)<<","<<M::bits(out.position.y)<<" native="<<x<<","<<y<<"\n";return 5;
        }
        for(const auto& e:out.events)for(U v:e){U actual;if(!(s>>actual)||actual!=v)return 6;}
        U extra;if(s>>extra)return 7;
        ++cases;
    }
    const auto count=std::stoul(argv[2]);
    if(roots.size()!=count||cases!=64*count)return 8;
    std::cout<<"models="<<roots.size()<<" comparisons="<<cases<<"\n";
}
