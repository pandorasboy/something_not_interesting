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
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-uniform-view-v1")return 2;
 const std::map<U,U> roots{{0x16f0028,0},{0x16e3c94,1},{0x16c7660,2},{0x16cdfcc,2},{0x16cb828,3},{0x16cf214,3}};
 std::set<std::pair<U,U>> seen;U v,seed,mode,idx,count,limit,out;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>mode>>idx>>count>>limit>>out)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second||out>1)return 3;
  std::array<Byte,512> src{},dest{},after{};
  if(!readbytes(f,src)||!readbytes(f,dest))return 3;
  U value,rd,wr,ir,iw,events;if(!(f>>value>>rd>>wr>>ir>>iw>>events)||!readbytes(f,after))return 3;
  U expected=0,reads=0,writes=0,bytes=0,calls=0;
  if(mode<2){
   if(idx>31||count>128||!out||limit)return 3;
   bytes=count;reads=24;calls=1;std::copy_n(src.begin(),bytes,dest.begin());
  }else if(mode==2){
   if((idx>31&&idx!=65535)||count>64||limit>64)return 3;
   reads=88;writes=48;calls=2;
   if(idx!=65535){expected=count;reads+=2;if(out){bytes=2*std::min(count,limit);reads+=24;++calls;std::copy_n(src.begin(),bytes,dest.begin());}}
  }else{
   if(idx>256||count>256||limit)return 3;
   const U n=std::min(count,256-idx);reads=8;
   if(out){bytes=2*n;reads+=16;calls=1;std::copy_n(src.begin(),bytes,dest.begin()+2*idx);}
   else{writes=2*n;if(n>=16)reads+=32;for(U j=0;j<n;++j){const auto x=idx+j;dest[2*x]=static_cast<Byte>(x);dest[2*x+1]=static_cast<Byte>(x>>8);}}
  }
  if(value!=expected||after!=dest||rd!=reads||wr!=writes||ir!=bytes||iw!=bytes||events!=calls){std::cerr<<"mismatch "<<std::hex<<v<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
