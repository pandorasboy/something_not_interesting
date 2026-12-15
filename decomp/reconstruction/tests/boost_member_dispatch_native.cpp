#include <cstdint>
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <stdexcept>
using U=std::uint64_t;
struct Dispatch {U receiver,argument,target,link,virt,reads,writes;};
static Dispatch invoke(U buffer,U object,U argument_region,U argument,const std::array<U,3>& fields,U point,U slot,U slot_value,U link){
 if(!buffer||argument<argument_region||argument>=argument_region+64)throw std::invalid_argument("fixture");
 const bool virt=(fields[1]&1)!=0;
 const U half=fields[1]>>1;
 const U adjustment=(fields[1]>>63)?(half|(U(1)<<63)):half;
 const U receiver=fields[2]+adjustment;
 if(receiver<object||receiver+8>object+128)throw std::invalid_argument("receiver");
 U target=fields[0];
 if(virt){
  if(!point||slot!=point+fields[0]||!slot_value||fields[0]%8)throw std::invalid_argument("virtual slot");
  target=slot_value;
 }else if(point||slot||slot_value)throw std::invalid_argument("direct binding");
 return {receiver,argument,target,link,U(virt),virt?U(40):U(24),0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-boost-member-dispatch-v1")return 2;
 const std::set<U> expected{0xa192d8,0xa29230,0xa2d94c,0xa46e7c,0xab6ea8,0xac139c,0xac6ba0,0xad8cd8,0xad909c,0xadacf0,0xadbf00,0xadc714,0xadce50,0xae2698,0xaeab40,0xaeca40,0xaf06ac,0xaf0880,0xaf0a54,0xaf3844,0xaf3a18,0xaf5638,0xaf580c,0xaf903c,0xaf9210,0xaf93e4,0xafc51c,0xafd714,0xb0120c,0xb03be8,0xb03dbc,0xb05e78,0xb07bfc,0xb095a0,0xb0a77c,0xb0d078,0xb0d24c,0xb0f270,0xb12654,0xb17838,0xb1a89c,0xb1bb54,0xb21e84,0xb225f0,0xb24edc,0xb26364,0xb26538,0xb29a18,0xb29bec,0xb2a968,0xb429c8,0xbf4958,0xbfa598,0xe4b3e4,0xe6c23c,0xe6c410,0x10d956c,0x10f1414,0x10f42fc,0x10f6bf8,0x12266e4};
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,buffer,object,argument_region,argument,point,slot,slot_value,link;
 f>>std::hex;
 while(f>>va>>seed>>buffer>>object>>argument_region>>argument){
  std::array<U,3> fields{};
  if(!(f>>fields[0]>>fields[1]>>fields[2]>>point>>slot>>slot_value>>link))return 3;
  std::array<U,7> want{};for(auto& x:want)if(!(f>>x))return 3;
  if(seed>=32||!expected.count(va)||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);auto r=invoke(buffer,object,argument_region,argument,fields,point,slot,slot_value,link);
  if(std::array<U,7>{r.receiver,r.argument,r.target,r.link,r.virt,r.reads,r.writes}!=want){std::cerr<<"dispatch mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=expected||seen.size()!=1952)return 3;
 std::cout<<"61 distinct roots, 1952 native/compiled comparisons passed\n";
}
