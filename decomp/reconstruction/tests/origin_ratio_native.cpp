#include "gt403/origin_ratio.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
using namespace gt403::OriginRatioModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="elf_va\toperation\twidth\tselector\tpair\talias\tinput_a\tinput_b\toutput_a\toutput_b")return 2;
    std::set<std::tuple<std::uint32_t,std::uint32_t,unsigned>> seen;
    unsigned count=0;
    while(std::getline(f,line)){
        std::istringstream row(line);std::uint32_t va,sel,a,b,x,y;unsigned width,k,alias;
        std::string op,extra;
        if(!(row>>std::hex>>va>>op>>std::dec>>width>>std::hex>>sel>>std::dec>>k>>alias>>std::hex>>a>>b>>x>>y)||row>>extra)return 2;
        if(k>=16||alias>1||!seen.emplace(va,sel,k).second)return 2;
        Pair result;
        if(op=="texture_ratio")result=texture_ratio(sel,static_cast<std::uint16_t>(a),static_cast<std::uint16_t>(b),alias!=0);
        else if(op=="origin_u8"||op=="origin_char"||op=="origin_u16"||op=="origin_s16"||op=="origin_u32"||op=="origin_s32"){
            if(alias)return 2;
            result=origin(sel,a,b,width,op=="origin_s16"||op=="origin_s32");
        } else return 2;
        if(result!=Pair{x,y}){
            std::cerr<<"native mismatch "<<std::hex<<va<<" selector "<<sel<<" pair "<<k<<"\n";return 1;
        }
        ++count;
    }
    if(count!=1344)return 2;
    std::cout<<count<<" direct native/compiled C++ origin and texture ratio cases passed\n";
}
