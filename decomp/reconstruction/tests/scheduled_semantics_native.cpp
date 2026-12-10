#include "gt403/scheduled_semantics.hpp"
#include <cfenv>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
using namespace gt403::ScheduledSwitchModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="elf_va\toperation\twidth\tselector\tpair\tinput_a\tinput_b\toutput_a\toutput_b"||std::fegetround()!=FE_TONEAREST)return 2;
    std::set<std::tuple<std::uint32_t,std::uint32_t,unsigned>> seen;
    unsigned count=0;
    while(std::getline(f,line)){
        std::istringstream row(line);std::uint32_t va,sel;std::uint64_t a,b,x,y;unsigned width,k;std::string op,extra;
        if(!(row>>std::hex>>va>>op>>std::dec>>width>>std::hex>>sel>>std::dec>>k>>std::hex>>a>>b>>x>>y)||row>>extra)return 2;
        if(k>=16||!seen.emplace(va,sel,k).second||std::feclearexcept(FE_ALL_EXCEPT))return 2;
        Pair result;
        if(op=="origin_float"&&width==32)result=origin<float>(sel,a,b);
        else if(op=="origin_double"&&width==64)result=origin<double>(sel,a,b);
        else if(op=="alignment_offset"&&width==32)result=alignment_offset(sel,a,b);
        else if(op=="short_root"&&width==32)result={short_root(sel),0};
        else if(op=="mature_root"&&width==32)result={mature_root(sel),0};
        else if(op=="particle_aim"&&width==32)result={particle_aim(sel),0};
        else return 2;
        if(result!=Pair{x,y}||std::fetestexcept(FE_ALL_EXCEPT)){
            std::cerr<<"native mismatch "<<std::hex<<va<<" selector "<<sel<<" pair "<<k<<"\n";return 1;
        }
        ++count;
    }
    if(count!=1107)return 2;
    std::cout<<count<<" direct native/compiled C++ scheduled switch semantic cases passed\n";
}
