#include "gt403/vector_element_destruction_families.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VectorElementDestructionFamiliesModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-vector-element-destruction-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> strides;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant,stride,capacity,used,payload_len,full,target;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant>>stride>>capacity>>used>>payload_len>>full>>target){
  if(seed>=16||kind!=1||!stride||stride>4096||capacity>4||used>capacity||size!=capacity*stride||wide!=size||size>4096||payload_len!=std::max<U>(256,size+64)||align!=4||type!=0||category!=0x40c00000||success||full>1||active!=(full&&capacity!=0)||!target||reentrant>1||!seen.emplace(va,seed).second||strides.emplace(va,stride).first->second!=stride)return 3;
  State s,want;s.payload.resize(payload_len);want.payload.resize(payload_len);s.handle.resize(24);want.handle.resize(24);U result,n;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>7)return 3;
  if(Get(s.handle,8)-Get(s.handle,0)!=used*stride||Get(s.handle,16)-Get(s.handle,0)!=size)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=full?DestroyVector(s,bias,stride,heap,reentrant,target):DestroyRange(s,stride,target);
  if(got.value!=result||got.events!=events||!equal(s,want)){std::cerr<<"base destruction mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||strides.size()!=224||seen.size()!=3584)return 3;
 std::cout<<"224 independent vector-element-destruction-families models, 3584 conditional native/compiled comparisons\n";
}
