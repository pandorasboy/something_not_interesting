#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct Target{U va,slot;};
static const std::map<U,Target> targets{{0x10879a0,{0x1087680,31398032}},{0x10999c8,{0x1099630,31415104}},{0x120ba40,{0x120b76c,31335984}},{0x1216314,{0x121602c,31360976}}};
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-punch-update-forward-v1")return 2;
 std::set<std::pair<U,U>> seen;U v,seed,bias,obj,data,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>obj>>data>>sp>>flags)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second)return 3;
  const auto m=seed/2;
  if(bias!=0x40000000ULL+((seed&1)<<32)||obj!=0x720100+16*(m%4)||data!=(m%4?0x730100+16*(m%4):0)||flags!=m<<28)return 3;
  std::array<U,31> gp{},final{};std::array<U,34> entry{},wantEntry{};std::array<U,160> ob{},after{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:ob)if(!(f>>x)||x>255)return 3;
  U avatar,dispatch,outflags,rd,wr,afterAvatar;if(!(f>>avatar>>dispatch)||avatar>255)return 3;
  for(auto& x:entry)if(!(f>>x))return 3;
  if(!(f>>outflags))return 3;
  for(auto& x:final)if(!(f>>x))return 3;
  if(!(f>>rd>>wr))return 3;
  for(auto& x:after)if(!(f>>x)||x>255)return 3;
  if(!(f>>afterAvatar))return 3;
  if(gp[0]!=obj||gp[1]!=data||gp[30]!=0x600000)return 3;
  auto result=gp;U expectedFlags=flags;
  if(data){
   const auto t=targets.at(v);auto e=gp;
   e[8]=0x1dbc;e[9]=4;e[16]=bias+t.slot;e[17]=bias+t.va;e[29]=sp-16;e[30]=bias+v+32;
   wantEntry[0]=bias+t.va;wantEntry[1]=sp-16;wantEntry[2]=flags;for(unsigned i=0;i<31;++i)wantEntry[i+3]=e[i];
   for(unsigned i=0;i<19;++i)result[i]=0x6a00000000000000ULL+seed*32+i;
   expectedFlags=((m+7)%16)<<28;
   for(unsigned i=0;i<8;++i)ob[40+i]=(data>>(8*i))&255;
   avatar=4;
  }
  result[0]=data?1:0;
  if(dispatch!=result[0]||entry!=wantEntry||outflags!=expectedFlags||final!=result||rd!=(data?24:0)||wr!=(data?25:0)||after!=ob||afterAvatar!=avatar)return 1;
 }
 if(!f.eof()||seen.size()!=targets.size()*32)return 3;
 for(auto const& t:targets)for(U s=0;s<32;++s)if(!seen.count({t.first,s}))return 3;
 std::cout<<targets.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
