#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <stdexcept>
using U=std::uint64_t;
struct Binding{U target,slot;};
static const std::map<U,Binding> bindings{{0xff3118,{0xff3144,31257952}},{0x100fb18,{0xff1d04,31418256}},{0x1023234,{0xff1d04,31418256}},{0x120abd0,{0xff1d04,31418256}}};
struct Entry{U pc,sp,flags;std::array<U,31> gp;std::array<U,64> fp;U reads,writes;};
static Entry render(U root,U bias,U sp,U begin,U end,U index,std::array<U,31> gp,const std::array<U,64>& fp,const std::array<U,16>& frames){
 if(begin>end||(end-begin)%8||index>0x7fffffff||(end-begin)/8>8)throw std::invalid_argument("frame storage");
 const U count=(end-begin)/8;
 gp[8]=begin;gp[9]=index;gp[10]=count;
 const U flags=(U(index<count)<<31)|(U(index==count)<<30)|(U(index>=count)<<29);
 if(index>=count)return {gp[30],sp,flags,gp,fp,20,0};
 const auto b=bindings.at(root);
 gp[8]=begin+index*8;gp[4]=frames.at(index*2);gp[5]=frames.at(index*2+1);gp[3]&=1;gp[16]=bias+b.slot;gp[17]=bias+b.target;
 return {bias+b.target,sp,flags,gp,fp,36,0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-guarded-frame-render-v1")return 2;
 std::set<std::pair<U,U>> seen;U v,seed,bias,slot,receiver,sp,begin,end,index,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>slot>>receiver>>sp>>begin>>end>>index>>flags)||seed>=32||!bindings.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||slot!=bias+bindings.at(v).slot||flags!=(seed/2)<<28)return 3;
  std::array<U,31> gp{};std::array<U,64> fp{};std::array<U,16> frames{};Entry want{};
  for(auto& x:gp)if(!(f>>x))return 3;
  for(auto& x:fp)if(!(f>>x))return 3;
  for(auto& x:frames)if(!(f>>x)||x>0xffffffff)return 3;
  if(gp[0]!=receiver||!(f>>want.pc>>want.sp>>want.flags))return 3;
  for(auto& x:want.gp)if(!(f>>x))return 3;
  for(auto& x:want.fp)if(!(f>>x))return 3;
  if(!(f>>want.reads>>want.writes))return 3;
  const auto got=render(v,bias,sp,begin,end,index,gp,fp,frames);
  if(got.pc!=want.pc||got.sp!=want.sp||got.flags!=want.flags||got.gp!=want.gp||got.fp!=want.fp||got.reads!=want.reads||got.writes!=want.writes)return 1;
 }
 if(!f.eof()||seen.size()!=bindings.size()*32)return 3;
 std::cout<<"4 distinct roots, 128 native/compiled comparisons passed\n";
}
