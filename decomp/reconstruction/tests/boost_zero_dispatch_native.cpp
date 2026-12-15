#include <cstdint>
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <stdexcept>
using U=std::uint64_t;
struct Dispatch {U receiver,target,link,virt,reads,writes;};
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
 return {receiver,target,link,U(virt),virt?U(40):U(24),0};
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-boost-zero-dispatch-v1")return 2;
 const std::set<U> expected{0xa1d2dc,0xa1d4c0,0xa22f84,0xa50f98,0xa52c98,0xb22248};
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,buffer,object,argument_region,argument,point,slot,slot_value,link;
 f>>std::hex;
 while(f>>va>>seed>>buffer>>object>>argument_region>>argument){
  std::array<U,3> fields{};
  if(!(f>>fields[0]>>fields[1]>>fields[2]>>point>>slot>>slot_value>>link))return 3;
  std::array<U,6> want{};for(auto& x:want)if(!(f>>x))return 3;
  if(seed>=32||!expected.count(va)||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);auto r=invoke(buffer,object,argument_region,argument,fields,point,slot,slot_value,link);
  if(std::array<U,6>{r.receiver,r.target,r.link,r.virt,r.reads,r.writes}!=want){std::cerr<<"dispatch mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=expected||seen.size()!=192)return 3;
 std::cout<<"6 distinct roots, 192 native/compiled comparisons passed\n";
}
