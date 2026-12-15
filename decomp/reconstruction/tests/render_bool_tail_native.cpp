#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct Binding{U target,slot;};
static const std::map<U,Binding> bindings{
 {0x10107b8,{0xff269c,31361968}},{0x1015a90,{0xff269c,31361968}},{0x1017794,{0xff269c,31361968}},
 {0x10700d0,{0xff269c,31361968}},{0x107eb30,{0xff269c,31361968}},{0x11c8f38,{0xff269c,31361968}},
 {0x10982b8,{0xff417c,31218040}},{0x11d4c10,{0xff417c,31218040}},{0x11fbc14,{0xff278c,31336736}}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;U reads,writes;};
static Entry forward(U root,U bias,U sp,U flags,std::array<U,31> gp,const std::array<U,64>& fp){
 const auto b=bindings.at(root);
 gp[4]=static_cast<std::uint32_t>(gp[4])&1U;
 gp[16]=bias+b.slot;gp[17]=bias+b.target;
 return {bias+b.target,sp,flags,gp,fp,8,0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-render-bool-tail-v1")return 2;
 std::set<std::pair<U,U>> seen;U v,seed,bias,slot,receiver,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>slot>>receiver>>sp>>flags)||seed>=32||!bindings.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||slot!=bias+bindings.at(v).slot)return 3;
  std::array<U,31> gp{};std::array<U,64> fp{};Entry want{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  if(gp[0]!=receiver||!(f>>want.pc>>want.sp>>want.flags))return 3;
  for(auto& x:want.gp)if(!(f>>x))return 3;
  for(auto& x:want.fp)if(!(f>>x))return 3;
  if(!(f>>want.reads>>want.writes))return 3;
  const auto got=forward(v,bias,sp,flags,gp,fp);
  if(got.pc!=want.pc||got.sp!=want.sp||got.flags!=want.flags||got.gp!=want.gp||got.fp!=want.fp||got.reads!=want.reads||got.writes!=want.writes)return 1;
 }
 if(!f.eof()||seen.size()!=9*32)return 3;
 std::cout<<"9 distinct roots, 288 native/compiled comparisons passed\n";
}
