#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct T{U va,slot,mode,off;};
static const std::map<U,T> targets{{0x16c55f4,{0x16c5620,0x1df52b8,0,40}},{0x16c5f80,{0x16c5fac,0x1df2a48,0,40}},{0x16cd964,{0x16c5620,0x1df52b8,0,40}},{0x16cda60,{0x16c5fac,0x1df2a48,0,40}},{0x16c492c,{0x16c4960,0x1dc0328,1,36}},{0x16c54e8,{0x16c551c,0x1dd9938,1,36}},{0x16cd6f0,{0x16c4960,0x1dc0328,1,36}},{0x16cd930,{0x16c551c,0x1dd9938,1,36}},{0x16c4fc4,{0x16b76b4,0x1dcc328,2,44}},{0x16c5e6c,{0x16c5ea8,0x1df7c48,2,44}},{0x16cd8a0,{0x16b76b4,0x1dcc328,2,44}},{0x16cda24,{0x16c5ea8,0x1df7c48,2,44}}};
struct State{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;bool operator==(const State& o)const{return pc==o.pc&&sp==o.sp&&flags==o.flags&&gp==o.gp&&fp==o.fp;}};
static bool readstate(std::istream& f,State& s){if(!(f>>s.pc>>s.sp>>s.flags))return false;for(auto& x:s.gp)if(!(f>>x))return false;for(auto& x:s.fp)if(!(f>>x))return false;return true;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-buffer-forward-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,ctx,sp,flags,supplied;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>ctx>>sp>>flags>>supplied)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||ctx!=0x720140ULL+0x1000*((seed/2)%4)||flags!=(seed/2)<<28)return 3;
  roots.insert(v);std::array<U,31> gp{};std::array<U,64> fp{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  State entry{},result{};U reads,writes;
  if(!readstate(f,entry)||!readstate(f,result)||!(f>>reads>>writes))return 3;
  const auto t=targets.at(v);auto args=gp;
  args[16]=bias+t.slot;args[17]=bias+t.va;
  args[0]=ctx;
  if(t.mode==0){
   args[9]=ctx;args[10]=args[1]=static_cast<std::uint16_t>(gp[0]);args[11]=args[2]=static_cast<std::uint32_t>(gp[1]);args[8]=args[3]=gp[2];
  }else if(t.mode==1){
   args[9]=ctx;args[10]=args[1]=gp[0];args[8]=args[2]=static_cast<std::uint32_t>(gp[1]);
  }else{
   args[10]=ctx;args[11]=args[1]=gp[0];args[9]=args[2]=gp[1];args[8]=args[3]=static_cast<std::uint32_t>(gp[2]);
  }
  if(t.mode)args[30]=bias+v+t.off+4;
  const State expected{bias+t.va,sp-(t.mode?16:0),flags,args,fp};
  if(!(entry==expected))return 1;
  if(t.mode){args[0]=static_cast<std::uint16_t>(supplied);args[30]=gp[30];}
  const State returned{t.mode?gp[30]:bias+t.va,sp,flags,args,fp};
  if(!(result==returned)||reads!=(t.mode?24ULL:16ULL)||writes!=(t.mode?8ULL:0ULL))return 1;
 }
 if(!f.eof()||roots.size()!=targets.size()||seen.size()!=targets.size()*32)return 3;
 for(U v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
