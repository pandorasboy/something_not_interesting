#include "gt403/avatar_world_angle.hpp"
#include <fstream>
#include <iostream>
#include <set>
int main(int argc,char** argv) {
    if (argc!=2) return 2;
    std::ifstream in(argv[1]);
    if (!in) return 2;
    in>>std::hex;
    std::set<unsigned> seen;
    std::uint64_t va;
    unsigned seed;
    std::uint32_t y,x,a,b,yn,xn,angle,degrees;
    while (in>>va>>seed>>y>>x>>a>>b>>yn>>xn>>angle>>degrees) {
        if (va!=0xfcf9a0 || seed>=32 || !seen.insert(seed).second) return 3;
        const auto got=gt403::AvatarWorldAngle::apply(y,x,a,b);
        if (got.y!=yn || got.x!=xn || got.angle!=angle || got.degrees!=degrees) {
            std::cerr<<"mismatch seed "<<seed<<"\n";return 1;
        }
    }
    if (!in.eof() || seen.size()!=32) return 4;
    std::cout<<"32 native/compiled avatar world-angle comparisons passed\n";
}
