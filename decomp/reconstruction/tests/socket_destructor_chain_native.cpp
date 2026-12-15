#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using U=std::uint64_t;
using Byte=std::uint8_t;
template<std::size_t N>static bool readbytes(std::istream& f,std::array<Byte,N>& a){for(auto& x:a){U n;if(!(f>>n)||n>255)return false;x=static_cast<Byte>(n);}return true;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-socket-destructor-chain-v1")return 2;
 const std::set<U> roots{0x1439ba4,0x143a8a4};std::set<std::pair<U,U>> seen;
 U v,seed,bias,obj,receiver,base;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>obj>>receiver>>base)||seed>=32||!roots.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||obj!=0x720100+16*((seed/2)%4)||receiver<=bias||base!=bias+31107064+16||(v==0x1439ba4&&receiver!=bias+31106784+16))return 3;
  std::array<Byte,160> before{},result{};
  if(!readbytes(f,before))return 3;
  U x0,x1,flags,rd,wr,stores;if(!(f>>x0>>x1>>flags>>rd>>wr>>stores)||!readbytes(f,result))return 3;
  U initial=0;for(unsigned i=0;i<8;++i){initial|=U(before[16+i])<<(8*i);before[16+i]=static_cast<Byte>(base>>(8*i));}
  const U depth=v==0x143a8a4?2:1;
  if(initial!=receiver||x0||x1!=base||flags!=0x60000000||rd!=40*depth||wr!=24*depth+16||stores!=depth||before!=result)return 1;
 }
 if(!f.eof()||seen.size()!=64)return 3;
 for(auto v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
