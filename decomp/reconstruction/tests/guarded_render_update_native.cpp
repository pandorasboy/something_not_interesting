#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
static const std::map<U,U> targets{{0xfefed0,0xfefab0},{0x10425a8,0x10425a4},{0x10f8ed4,0x10f8e10},{0x1100c40,0x1100b80}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;U reads,writes;};
static Entry update(U root,U bias,U point,U sp,U flags,U guard,std::array<U,31> gp,const std::array<U,64>& fp){
 if(guard){gp[8]=guard;return {gp[30],sp,flags,gp,fp,8,0};}
 const U target=bias+targets.at(root);gp[8]=point;gp[1]=target;
 return {target,sp,flags,gp,fp,24,0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-guarded-render-update-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,point,receiver,sp,flags,guard;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>point>>receiver>>sp>>flags>>guard)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||!point||bool(guard)!=bool((seed/2)&1))return 3;
  roots.insert(v);
  std::array<U,31> gp{};std::array<U,64> fp{};Entry want{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  if(gp[0]!=receiver||!(f>>want.pc>>want.sp>>want.flags))return 3;
  for(auto& x:want.gp)if(!(f>>x))return 3;
  for(auto& x:want.fp)if(!(f>>x))return 3;
  if(!(f>>want.reads>>want.writes))return 3;
  const auto got=update(v,bias,point,sp,flags,guard,gp,fp);
  if(got.pc!=want.pc||got.sp!=want.sp||got.flags!=want.flags||got.gp!=want.gp||got.fp!=want.fp||got.reads!=want.reads||got.writes!=want.writes)return 1;
 }
 if(!f.eof()||roots.empty()||seen.size()!=roots.size()*32)return 3;
 for(U v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
