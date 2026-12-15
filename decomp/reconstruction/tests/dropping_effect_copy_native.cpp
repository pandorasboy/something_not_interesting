#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using U=std::uint64_t;
using Byte=std::uint8_t;
template<std::size_t N>static bool readbytes(std::istream& f,std::array<Byte,N>& a){for(auto& x:a){U n;if(!(f>>n)||n>255)return false;x=static_cast<Byte>(n);}return true;}
template<std::size_t N>static void put(std::array<Byte,N>& a,std::size_t off,U value,unsigned bytes){for(unsigned j=0;j<bytes;++j)a.at(off+j)=static_cast<Byte>(value>>(j*8));}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-dropping-effect-copy-v1")return 2;
 std::set<U> seen;U v,seed,bias,n,dst,src,dp,bp;f>>std::hex;
 const std::array<U,16> counts{0,1,2,3,4,5,6,7,8,9,10,0,1,4,8,10};
 const std::array<std::pair<unsigned,unsigned>,14> fields{{{0x88,4},{0x8c,4},{0x90,4},{0xd8,8},{0x94,1},{0x98,8},{0xa0,1},{8,8},{0xa8,1},{0xac,8},{0xb4,4},{0xb8,1},{0xbc,4},{0xc0,4}}};
 while(f>>v){
  if(!(f>>seed>>bias>>n>>dst>>src>>dp>>bp)||v!=0xb2aa8c||seed>=32||!seen.insert(seed).second||n!=counts[seed/2]||bias!=0x40000000ULL+((seed&1)<<32)||dp!=bias+30588032||bp!=bias+30588216)return 3;
  std::array<Byte,256> before{},source{},result{};
  if(!readbytes(f,before)||!readbytes(f,source))return 3;
  U out,rsrc,vptr,flags,rd,wr;if(!(f>>out>>rsrc>>vptr>>flags>>rd>>wr)||!readbytes(f,result))return 3;
  put(before,16,dp,8);put(before,16+0xc8,dst+0xc8,8);put(before,16+0xd0,dst+0xc8,8);
  std::set<unsigned> reads,writes;
  auto copy=[&](unsigned off,unsigned bytes){std::copy_n(source.begin()+16+off,bytes,before.begin()+16+off);for(unsigned j=0;j<bytes;++j){reads.insert(off+j);writes.insert(off+j);}};
  copy(0x10,static_cast<unsigned>(n*8));copy(0x60,static_cast<unsigned>(n*4));
  for(auto p:fields)copy(p.first,p.second);
  for(unsigned j=0;j<8;++j)writes.insert(j);
  for(unsigned j=0;j<16;++j)writes.insert(0xc8+j);
  if(out!=dst||rsrc!=src||vptr!=dp||flags!=(n?0x60000000:0x80000000)||rd!=48+reads.size()||wr!=24+writes.size()||before!=result)return 1;
 }
 if(!f.eof()||seen.size()!=32)return 3;
 for(U s=0;s<32;++s)if(!seen.count(s))return 3;
 std::cout<<"1 distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
