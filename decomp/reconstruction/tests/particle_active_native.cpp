#include "gt403/particle_active.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleActiveModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-active-v1")return 2;
 std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  if((va!=0xfbb444&&va!=0xbae778)||kind!=(va==0xbae778)||seed>=32||!seen[va].insert(seed).second)return 3;
  if(kind==0){
    U app,active,constant;W delta,divisor;Bytes a{},want{};
    if(!(f>>app>>active>>delta>>divisor>>constant))return 3;
    for(auto& v:a)if(!(f>>v)||v>255)return 3;
    for(auto& v:want)if(!(f>>v)||v>255)return 3;
    Update(a,app,active,delta,divisor,constant);
    if(a!=want){std::cerr<<"update mismatch "<<seed;for(unsigned i=0;i<a.size();++i)if(a[i]!=want[i])std::cerr<<" "<<i<<":"<<a[i]<<"!="<<want[i];std::cerr<<"\n";return 1;}
  }else{
    namespace pi=gt403::ParticleInitModel;
    U index;W typ,duration,loop,ret;pi::Pair pos{},offset{};pi::Triple color{};pi::Defaults d{};pi::Handle h{},want_h{};pi::Extra extra{},want_extra{};pi::Pool p{},want{};
    if(!(f>>index>>typ>>duration>>loop))return 3;
    for(auto& v:pos)if(!(f>>v))return 3;
    for(auto& v:offset)if(!(f>>v))return 3;
    for(auto& v:color)if(!(f>>v))return 3;
    for(auto& v:d)if(!(f>>v)||v>255)return 3;
    for(auto& v:h)if(!(f>>v))return 3;
    for(auto& v:extra)if(!(f>>v)||v>255)return 3;
    for(auto& a:p)for(auto& v:a)if(!(f>>v)||v>255)return 3;
    if(!(f>>ret)||ret!=0)return 3;
    for(auto& v:want_h)if(!(f>>v))return 3;
    for(auto& v:want_extra)if(!(f>>v)||v>255)return 3;
    for(auto& a:want)for(auto& v:a)if(!(f>>v)||v>255)return 3;
    Launch(p,extra,typ,pos,offset,d);
    if(p!=want||extra!=want_extra||h!=want_h){std::cerr<<"launch mismatch "<<seed<<"\n";return 1;}
  }
  ++total;
 }
 if(!f.eof()||seen.size()!=2)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-active models, "<<total<<" native/compiled comparisons\n";
}
