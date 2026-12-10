#include "gt403/avatar_pose.hpp"
#include <cfenv>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <tuple>

using namespace gt403::AvatarPoseModel;
static float from_bits(std::uint32_t x) {float v;std::memcpy(&v,&x,4);return v;}
static std::uint32_t bits(float x) {std::uint32_t v;std::memcpy(&v,&x,4);return v;}
int main(int argc,char** argv) {
    if (argc!=2 || std::fesetround(FE_TONEAREST)!=0) return 2;
    const std::map<unsigned,Pose> poses{{0xde78b4,Pose::zombie_arms},{0xde950c,Pose::machine_gun},
        {0xe088c4,Pose::carry_egg},{0x1086a4c,Pose::mekleth},{0x1095044,Pose::celestius},
        {0x10a5b14,Pose::mystical_lamp},{0x1200c04,Pose::garuda},{0x12071cc,Pose::arm_blades}};
    std::ifstream f(argv[1]);
    std::string magic;
    if (!std::getline(f,magic) || magic!="gt403-pose-v1") return 2;
    unsigned va,seed,null_avatar,aa,bb,pp,qq,dt,flag,ea,eb,ef,returned,fpsr;
    std::uint64_t ptr,base,ep;
    std::map<unsigned,unsigned> counts;
    std::set<std::tuple<unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned,unsigned>> seen;
    while (f>>va>>seed>>null_avatar>>aa>>bb>>pp>>qq>>dt>>flag>>ptr>>base>>ea>>eb>>ef>>ep>>returned>>fpsr) {
        if (!poses.count(va) || seed>1 || null_avatar>1 || flag>255 || returned>1 ||
            !seen.emplace(va,seed,null_avatar,aa,bb,pp,qq,dt).second) return 2;
        if (std::feclearexcept(FE_ALL_EXCEPT)!=0) return 2;
        auto s=update(poses.at(va),State{from_bits(aa),from_bits(bb),static_cast<std::uint8_t>(flag),ptr,false},
                      from_bits(pp),from_bits(qq),from_bits(dt),null_avatar!=0,base);
        const auto exceptions=std::fetestexcept(FE_ALL_EXCEPT);
        const auto actual_fpsr=exceptions&FE_INEXACT?16u:0u;
        if (bits(s.a)!=ea || bits(s.b)!=eb || s.control!=ef || s.object_avatar!=ep ||
            s.returned!=(returned!=0) || actual_fpsr!=fpsr || (exceptions&~FE_INEXACT)) {
            std::cerr<<"native mismatch "<<std::hex<<va<<" a/b "<<bits(s.a)<<'/'<<bits(s.b)
                     <<" expected "<<ea<<'/'<<eb<<" fpsr "<<actual_fpsr<<'/'<<fpsr<<std::dec<<" case "<<seen.size()<<'\n';
            return 1;
        }
        ++counts[va];
    }
    if (!f.eof() || counts.size()!=poses.size() || seen.size()!=1560) return 2;
    for (auto p:counts) if (p.second!=((p.first==0x1200c04 || p.first==0x12071cc)?204u:192u)) return 2;
    std::cout<<seen.size()<<" direct native/compiled C++ avatar pose cases passed\n";
}
