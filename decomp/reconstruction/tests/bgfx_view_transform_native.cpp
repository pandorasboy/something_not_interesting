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
static std::array<Byte,64> identity(){std::array<Byte,64> a{};for(unsigned i=0;i<4;++i){a[i*20+2]=0x80;a[i*20+3]=0x3f;}return a;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-view-transform-v1")return 2;
 const std::set<U> roots{0x16cb760,0x16cf14c};std::set<std::pair<U,U>> seen;U v,seed,bias,raw,ctx,x0,x1,x2,sp,flags;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>raw>>ctx>>x0>>x1>>x2>>sp>>flags)||seed>=32||!roots.count(v)||!seen.emplace(v,seed).second||raw!=x0||flags!=(seed/2)<<28)return 3;
  const auto m=seed/2;const U view=static_cast<std::uint16_t>(raw);const std::array<U,4> views{0,1,7,255};
  if(view!=views[m/4]||ctx!=0x10000000+(m/4)*0x100000||bias!=0x40000000ULL+((seed&1)<<32)||bool(x1)!=bool(m&1)||bool(x2)!=bool(m&2))return 3;
  std::array<Byte,208> before{},result{};std::array<Byte,64> src1{},src2{};
  if(!readbytes(f,before)||!readbytes(f,src1)||!readbytes(f,src2))return 3;
  U dst,ret,arg,n,rd,wr,ir,iw;
  if(!(f>>dst>>ret>>arg>>n>>rd>>wr>>ir>>iw)||!readbytes(f,result))return 3;
  const auto a=x1?src1:identity();const auto b=x2?src2:identity();
  std::copy(a.begin(),a.end(),before.begin()+16);std::copy(b.begin(),b.end(),before.begin()+80);
  const U out=ctx+0x313b3b0+0xb0*view;const U nc=U(bool(x1))+U(bool(x2));const U kinds=1+U(bool(x1)!=bool(x2));
  if(dst!=out||ret!=out+64||arg!=x2||n!=64||rd!=48+16*kinds||wr!=40+16*(2-nc)||ir!=64*nc||iw!=128||result!=before)return 1;
 }
 if(!f.eof()||seen.size()!=64)return 3;
 for(auto v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
