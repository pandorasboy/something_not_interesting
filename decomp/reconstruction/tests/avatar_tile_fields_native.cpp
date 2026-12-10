#include "gt403/avatar_tile_fields.hpp"
#include <cfenv>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
using namespace gt403::AvatarTileFieldModel;
static std::vector<std::string> split(const std::string& s,char sep) {
    std::vector<std::string> out;std::istringstream stream(s);std::string v;
    while(std::getline(stream,v,sep))out.push_back(v);
    return out;
}
static std::uint32_t number(const std::string& s){return static_cast<std::uint32_t>(std::stoul(s,nullptr,16));}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="elf_va\toperation\tseed\tinputs\treturn\twrites\tfpsr"||std::fegetround()!=FE_TONEAREST)return 2;
    std::set<std::pair<std::string,unsigned>> seen;
    unsigned count=0;
    while(std::getline(f,line)){
        auto c=split(line,'\t');if(c.size()!=7)return 2;
        auto seed=std::stoul(c[2]);if(seed>=64||!seen.emplace(c[0],seed).second)return 2;
        auto vals=split(c[3],',');if(vals.size()!=16)return 2;
        Words p{};for(unsigned i=0;i<16;++i)p[i]=number(vals[i]);
        if(std::feclearexcept(FE_ALL_EXCEPT))return 2;
        Result r;
        const auto& op=c[1];
        if(op=="reset_punch")r=reset_punch(p);
        else if(op=="parent_facing")r=parent_facing(p);
        else if(op=="clothing_items")r=clothing_items(p);
        else if(op=="shoes_are_of_type")r=shoes_are_of_type(p);
        else if(op=="tile_breakable")r=tile_breakable(p);
        else if(op=="tile_bedrock")r=tile_bedrock(p);
        else if(op=="tile_flippable")r=tile_flippable(p);
        else if(op=="tile_sign")r=tile_sign(p);
        else if(op=="race_start")r=race_start(p);
        else if(op=="starfighter_tick")r=starfighter_tick(p);
        else if(op=="bumblebot_rewind")r=bumblebot_rewind(p);
        else return 2;
        std::vector<Write> expected;
        if(c[5]!="-")for(const auto& w:split(c[5],',')){
            auto parts=split(w,':');if(parts.size()!=3)return 2;
            expected.emplace_back(number(parts[0]),number(parts[1]),number(parts[2]));
        }
        std::sort(r.writes.begin(),r.writes.end());std::sort(expected.begin(),expected.end());
        auto flags=std::fetestexcept(FE_ALL_EXCEPT);
        if((flags&~FE_INEXACT)||((flags&FE_INEXACT)?16U:0U)!=number(c[6])||r.returned!=number(c[4])||r.writes!=expected){
            std::cerr<<"semantic mismatch "<<c[0]<<" "<<op<<" seed "<<seed<<"\n";return 1;
        }
        ++count;
    }
    if(count!=704)return 2;
    std::cout<<count<<" direct native/compiled C++ avatar and tile field cases passed\n";
}
