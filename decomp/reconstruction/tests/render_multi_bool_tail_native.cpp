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
 {0x10218a4,{0xff3a50,31178440}},{0x11124d4,{0xff3460,31219368}},
 {0x115ed64,{0xff1bd8,31288032}},{0x11a7468,{0xff2388,31314040}},{0x11ae97c,{0xff1bd8,31288032}},
 {0x10438c8,{0xff206c,31258456}},{0x114cb64,{0xff206c,31258456}},{0x11502f4,{0xff206c,31258456}}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;U reads,writes;};
static Entry forward(U root,U bias,U sp,U flags,std::array<U,31> gp,const std::array<U,64>& fp){
 const auto b=bindings.at(root);
 gp[3]=static_cast<std::uint32_t>(gp[3])&1U;
 if(b.target==0xff206c){gp[4]=static_cast<std::uint32_t>(gp[4])&1U;gp[5]=static_cast<std::uint32_t>(gp[5])&1U;}
 gp[16]=bias+b.slot;gp[17]=bias+b.target;
 return {bias+b.target,sp,flags,gp,fp,8,0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-render-multi-bool-tail-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,slot,receiver,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>slot>>receiver>>sp>>flags)||seed>=32||!bindings.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||slot!=bias+bindings.at(v).slot)return 3;
  roots.insert(v);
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
 if(!f.eof()||roots.empty()||seen.size()!=roots.size()*32)return 3;
 for(U v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
