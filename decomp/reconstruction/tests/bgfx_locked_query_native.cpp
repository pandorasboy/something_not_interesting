#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
using Byte=std::uint8_t;
template<std::size_t N>static bool readbytes(std::istream& f,std::array<Byte,N>& a){for(auto& x:a){U n;if(!(f>>n)||n>255)return false;x=static_cast<Byte>(n);}return true;}
template<std::size_t N>static U get(const std::array<Byte,N>& a,unsigned off,unsigned n){U x=0;for(unsigned i=0;i<n;++i)x|=U(a.at(off+i))<<(8*i);return x;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-locked-query-v1")return 2;
 const std::map<U,U> roots{{0x16c9054,0},{0x16ce690,0},{0x16ca0ac,1},{0x16ce99c,1},{0x16cafd4,2},{0x16ceba4,2}};
 std::set<std::pair<U,U>> seen;U v,seed,mode,handle,selector,framebuf,query,outptr,ptr;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>mode>>handle>>selector>>framebuf>>query>>outptr>>ptr)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second||framebuf>1||query>0xffffffff||(outptr!=0&&outptr!=0x730100))return 3;
  std::array<Byte,40> record{};std::array<Byte,32> before{},after{};
  if(!readbytes(f,record)||!readbytes(f,before))return 3;
  U value,rd,wr,events;if(!(f>>value>>rd>>wr>>events)||!readbytes(f,after))return 3;
  U expected=0,reads=0,writes=mode==0?32:40;
  if(mode==0){if(get(record,0,8)!=ptr)return 3;expected=ptr;reads=80;}
  else if(mode==1){
   if(record[16]!=framebuf)return 3;
   expected=framebuf?0xffff:get(record,2*std::min<U>(selector&255,8),2);
   reads=81+(framebuf?0:2);
   if(!framebuf&&(selector&255)>=8)reads=82; // flag byte overlaps sentinel handle read
  }else{
   expected=query==0?0:query==0x80000000?2:1;reads=92;
   if(expected==1&&outptr){for(unsigned j=0;j<4;++j)before[16+j]=static_cast<Byte>(query>>(8*j));writes+=4;}
  }
  if(value!=expected||after!=before||rd!=reads||wr!=writes||events!=2){std::cerr<<"mismatch "<<std::hex<<v<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
