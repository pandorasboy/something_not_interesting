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
static U getptr(const std::array<Byte,160>& a){U x=0;for(unsigned i=0;i<8;++i)x|=U(a[16+i])<<(8*i);return x;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-range-copy-cleanup-v1")return 2;
 const std::set<U> roots{0x1642eac,0x1667d40,0xaac0d4,0xaac104};std::set<std::pair<U,U>> seen;U v,seed,bias,n,dst,src,owned;f>>std::hex;
 const std::array<U,16> counts{0,1,2,3,7,8,15,16,31,32,63,64,0,1,9,47};
 while(f>>v){
  if(!(f>>seed>>bias>>n>>dst>>src>>owned)||seed>=32||!roots.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||dst==src)return 3;
  const bool cleanup=v==0xaac0d4||v==0xaac104;const auto m=seed/2;
  if(n!=(cleanup?0:counts[m])||bool(owned)!=(cleanup&&m%2))return 3;
  std::array<Byte,160> before{},source{},result{};
  if(!readbytes(f,before)||!readbytes(f,source))return 3;
  U rd,wr,ir,iw,events,live;
  if(!(f>>rd>>wr>>ir>>iw>>events>>live)||!readbytes(f,result))return 3;
  if(cleanup){
   if(getptr(before)!=owned)return 3;
   // Independently model removal of the single initialized allocation from
   // the ownership ledger and the field reset, not a real host free.
   std::set<U> allocations;if(owned)allocations.insert(owned);
   const U releases=owned?allocations.erase(owned):0;
   std::fill_n(before.begin()+16,12,Byte{0});
   if(rd!=8||wr!=(owned?12:4)||ir||iw||events!=releases||live!=allocations.size())return 1;
  }else{
   std::copy_n(source.begin()+16,n,before.begin()+16);
   if(rd!=(n==1?1:0)||wr!=rd||ir!=(n==1?0:n)||iw!=ir||events!=(n==1?0:1)||live)return 1;
  }
  if(before!=result)return 1;
 }
 if(!f.eof()||seen.size()!=128)return 3;
 for(auto v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
