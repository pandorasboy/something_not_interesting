#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct T{U va,slot,mode;};
static const std::map<U,T> targets{{0x16b7104,{0x16c7e10,0x1dc5a78,1}},{0x16c4ce0,{0x16c4cf8,0x1dc5fc8,1}},{0x16c51a8,{0x16b7a88,0x1df7580,1}},{0x16ca13c,{0x16ca154,0x1ddc780,1}},{0x16cab5c,{0x16cab74,0x1dca5a0,1}},{0x16cd72c,{0x16c4cf8,0x1dc5fc8,1}},{0x16cd8e4,{0x16b7a88,0x1df7580,1}},{0x16ce164,{0x16c7e10,0x1dc5a78,1}},{0x16cea2c,{0x16ca154,0x1ddc780,1}},{0x16ceb6c,{0x16cab74,0x1dca5a0,1}},{0x16cd724,{0x16c4b3c,0x1dede48,0}},{0x16cd8dc,{0x16c5000,0x1dccca0,0}},{0x16ce088,{0x16b6094,0x1de2788,0}},{0x16ce688,{0x16c8eac,0x1dc3ed0,0}},{0x16d00a4,{0x16b5a38,0x1de5968,0}},{0x16c311c,{0x16bdf2c,0x1dbc620,2}},{0x16c41b4,{0x16bc4b0,0x1dce248,2}},{0x16cce6c,{0x16bc4b0,0x1dce248,2}},{0x16cf350,{0x16bdf2c,0x1dbc620,2}}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;U reads,writes;};
static Entry forward(U root,U bias,U ctx,U sp,U flags,std::array<U,31> gp,const std::array<U,64>& fp){
 const auto t=targets.at(root);const auto handle=gp[0];
 if(t.mode){gp[0]=gp[8]=ctx;gp[1]=handle&(t.mode==1?0xffff:1);}
 else gp[0]=handle&0xffff;
 gp[16]=bias+t.slot;gp[17]=bias+t.va;
 return {bias+t.va,sp,flags,gp,fp,t.mode?16ULL:8ULL,0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-typed-tail-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,ctx,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>ctx>>sp>>flags)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||ctx!=0x720140ULL+0x1000*((seed/2)%4)||flags!=(seed/2)<<28)return 3;
  roots.insert(v);
  std::array<U,31> gp{};std::array<U,64> fp{};Entry want{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  if(!(f>>want.pc>>want.sp>>want.flags))return 3;
  for(auto& x:want.gp)if(!(f>>x))return 3;
  for(auto& x:want.fp)if(!(f>>x))return 3;
  if(!(f>>want.reads>>want.writes))return 3;
  const auto got=forward(v,bias,ctx,sp,flags,gp,fp);
  if(got.pc!=want.pc||got.sp!=want.sp||got.flags!=want.flags||got.gp!=want.gp||got.fp!=want.fp||got.reads!=want.reads||got.writes!=want.writes)return 1;
 }
 if(!f.eof()||roots.size()!=targets.size()||seen.size()!=targets.size()*32)return 3;
 for(U v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
