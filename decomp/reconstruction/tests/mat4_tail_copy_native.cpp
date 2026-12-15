#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct Target{U va,slot;bool mul;};
static const std::map<U,Target> targets{{0x9f6f1c,{0x9f6f44,0x1db94b0,false}},{0x9f73a8,{0x9f73d0,0x1de46a8,false}},{0x9fa228,{0x9fa250,0x1dd48a0,false}},{0x9fa6ac,{0x9fa6d4,0x1dcd540,false}},{0x9f6810,{0x9f6a80,0x1df1520,true}},{0x9f6bac,{0x9f6a80,0x1df1520,true}},{0x9f9e5c,{0x9f47a8,0x1dead18,true}},{0x9f9eb8,{0x9f47a8,0x1dead18,true}}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;std::array<U,8> output;U reads,writes;};
static Entry copy_forward(U root,U bias,U sp,U flags,std::array<U,31> gp,std::array<U,64> fp,const std::array<U,8>& source){
 const auto t=targets.at(root);const auto lhs=gp[0];
 gp[0]=gp[8];if(t.mul){gp[1]=lhs;gp[9]=lhs;}
 gp[16]=bias+t.slot;gp[17]=bias+t.va;fp[0]=source[6];fp[1]=source[7];
 return {bias+t.va,sp,flags,gp,fp,source,72,64};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-mat4-tail-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,src,other,dst,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>src>>other>>dst>>sp>>flags)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||src==other||src==dst||other==dst)return 3;
  roots.insert(v);
  std::array<U,31> gp{};std::array<U,64> fp{};std::array<U,8> source{},old{};Entry want{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  for(auto& x:source)if(!(f>>x))return 3;
  for(auto& x:old)if(!(f>>x))return 3;
  if(gp[8]!=dst||(targets.at(v).mul?(gp[0]!=other||gp[1]!=src):gp[0]!=src)||!(f>>want.pc>>want.sp>>want.flags))return 3;
  for(auto& x:want.gp)if(!(f>>x))return 3;
  for(auto& x:want.fp)if(!(f>>x))return 3;
  for(auto& x:want.output)if(!(f>>x))return 3;
  if(!(f>>want.reads>>want.writes))return 3;
  const auto got=copy_forward(v,bias,sp,flags,gp,fp,source);
  if(got.pc!=want.pc||got.sp!=want.sp||got.flags!=want.flags||got.gp!=want.gp||got.fp!=want.fp||got.output!=want.output||got.reads!=want.reads||got.writes!=want.writes)return 1;
 }
 if(!f.eof()||roots.size()!=8||seen.size()!=roots.size()*32)return 3;
 for(U v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
