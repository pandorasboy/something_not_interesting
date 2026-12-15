#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
using Bytes=std::vector<unsigned char>;
W get(const Bytes& b,std::size_t o,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(b.at(o+i))<<(8*i);return x;}
void put(Bytes& b,std::size_t o,W x,unsigned n){for(unsigned i=0;i<n;++i)b.at(o+i)=static_cast<unsigned char>(x>>(8*i));}
bool read(std::istringstream& s,Bytes& b){for(auto& x:b){W a;if(!(s>>a)||a>255)return false;x=static_cast<unsigned char>(a);}return true;}
void reset(Bytes& b,std::size_t p,const Bytes& defaults){
 auto zero=[&](unsigned o,unsigned n){std::fill_n(b.begin()+static_cast<std::ptrdiff_t>(p+o),n,0);};
 zero(4,1);zero(0x70,4);zero(0x98,4);
 zero(0x2c,1);zero(0x24,1);zero(0x28,4);zero(0x20,4);zero(8,16);zero(0x39,8);zero(0x34,8);zero(0x30,4);zero(0x74,2);zero(0x80,2);zero(0x84,8);zero(0x64,4);zero(0x90,8);
 put(b,p+0x18,0x100000000ULL,8);put(b,p+0x5c,0x3f8000003f800000ULL,8);put(b,p+0x78,0x3f800000,8);
 std::copy(defaults.begin(),defaults.end(),b.begin()+static_cast<std::ptrdiff_t>(p+0x44));
}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-zombie-shutdown-v1")return 2;
 std::set<W> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,index,id0,id1,ptr;
  if(!(s>>root>>seed>>index>>id0>>id1>>ptr)||root!=0x1113ad4||seed>=32||index>7)return 3;
  Bytes defaults(16),embedded(160),pool(32*160);if(!read(s,defaults)||!read(s,embedded)||!read(s,pool))return 4;
  if(get(embedded,0x70,4)==500)reset(embedded,0,defaults);
  for(W idx:{id0,id1})if(idx<32)reset(pool,idx*160,defaults);
  std::array<W,3> actual{};for(auto& x:actual)if(!(s>>x))return 5;
  Bytes em(160),pp(32*160);W trailing;if(!read(s,em)||!read(s,pp)||s>>trailing)return 5;
  if(actual!=std::array<W,3>{0x500100,id1<32?0xffffffffULL:id1,id0<32?0xffffffffULL:id0}||embedded!=em||pool!=pp||!seen.insert(seed).second){std::cerr<<"mismatch "<<std::hex<<seed<<"\n";return 6;}
 }
 if(seen.size()!=32)return 7;
 std::cout<<"1 distinct roots, 32 native/compiled comparisons passed\n";
}
