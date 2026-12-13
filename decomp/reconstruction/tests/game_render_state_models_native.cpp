#include "gt403/game_render_state_models.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::GameRenderStateModel;
template<class B> bool readBytes(std::istream& f,B& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;}
bool read(std::istream& f,State& s){return readBytes(f,s.object)&&readBytes(f,s.pool)&&readBytes(f,s.guard);}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-game-render-state-models-v1")return 2;
    std::map<U,std::set<U>> seen;std::array<unsigned,4> count{};U va,seed,kind,result;f>>std::hex;unsigned comparisons=0;
    while(f>>va>>seed>>kind){
        if(seed>=16||kind>3||!seen[va].insert(seed).second)return 3;
        State s,w;if(!read(f,s)||!(f>>result)||!read(f,w))return 4;
        if(Execute(s,kind)!=result||s.object!=w.object||s.pool!=w.pool||s.guard!=w.guard){std::cerr<<"render-state mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++comparisons;++count[kind];
    }
    if(!f.eof()||seen.size()!=4||comparisons!=64||count!=std::array<unsigned,4>{16,16,16,16})return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=4 comparisons=64\n";
}
