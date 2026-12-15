#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
using W=std::uint64_t;
using Bytes=std::vector<unsigned char>;
W get(const Bytes& b,std::size_t o,unsigned n){
 W x=0;for(unsigned i=0;i<n;++i)x|=W(b.at(o+i))<<(8*i);return x;
}
void put(Bytes& b,std::size_t o,W x,unsigned n){
 for(unsigned i=0;i<n;++i)b.at(o+i)=static_cast<unsigned char>(x>>(8*i));
}
bool read(std::istringstream& s,Bytes& b){
 for(auto& x:b){W a;if(!(s>>a)||a>255)return false;x=static_cast<unsigned char>(a);}return true;
}
void shutdown(Bytes& obj,Bytes& data,W ptr,const Bytes& defaults){
 put(obj,24,ptr,8);
 const auto p=get(obj,32,4)*0x288+24;
 if(!data.at(p+4)||get(data,p+0x70,4)!=get(obj,0x9c,4))return;
 auto zero=[&](unsigned o,unsigned n){
  std::fill_n(data.begin()+static_cast<std::ptrdiff_t>(p+o),n,0);
 };
 zero(4,1);zero(0x70,4);zero(0x98,4);zero(0x2c,1);zero(0x24,1);
 zero(0x28,4);zero(0x20,4);zero(8,16);zero(0x39,8);zero(0x34,8);
 zero(0x30,4);zero(0x74,2);zero(0x80,2);zero(0x84,8);zero(0x64,4);zero(0x90,8);
 put(data,p+0x18,0x100000000ULL,8);put(data,p+0x5c,0x3f8000003f800000ULL,8);
 put(data,p+0x78,0x3f800000,8);
 std::copy(defaults.begin(),defaults.end(),data.begin()+static_cast<std::ptrdiff_t>(p+0x44));
}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;
 if(!std::getline(f,line)||line!="gt403-renderer-shutdown-v1")return 2;
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ptr;
  if(!(s>>root>>seed>>ptr)||(root!=0x102d9b4&&root!=0x102e974)||seed>=32||ptr!=0xa00100)return 3;
  Bytes defaults(16),obj(0x420),data(4*0x288),want_obj(0x420),want_data(4*0x288);
  if(!read(s,defaults)||!read(s,obj)||!read(s,data)||get(obj,32,4)>=4)return 4;
  W trailing;if(!read(s,want_obj)||!read(s,want_data)||s>>trailing)return 5;
  shutdown(obj,data,ptr,defaults);
  if(obj!=want_obj||data!=want_data||!seen.emplace(root,seed).second){
   std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 6;
  }
 }
 if(seen.size()!=64)return 7;
 std::cout<<"2 distinct candidates, 64 native/compiled comparisons passed\n";
}
