#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
using U=std::uint64_t;
using Byte=std::uint8_t;
template<class A>static bool readbytes(std::istream& f,A& a){for(auto& x:a){U n;if(!(f>>n)||n>255)return false;x=static_cast<Byte>(n);}return true;}
template<class A>static U get(const A& a,unsigned off){U n=0;for(unsigned j=0;j<8;++j)n|=U(a.at(off+j))<<(8*j);return n;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-std-container-release-v1")return 2;
 const std::map<U,U> roots{{0xa237c8,0},{0xa6e724,0},{0x10c5778,0},{0x113a1c0,0},{0x122a468,1},{0x122a514,1}};
 std::set<std::pair<U,U>> seen;U v,seed,mode,n,first,count;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>mode>>n>>first>>count)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second||n>7||first>1||first+n>8)return 3;
  std::array<Byte,96> obj{},after{};std::array<Byte,80> table{},actual{};
  if(!readbytes(f,obj)||!readbytes(f,table))return 3;
  U rd,wr,events;if(!(f>>rd>>wr>>events)||events>8)return 3;
  std::array<U,8> freed{},want{};for(auto& a:freed)if(!(f>>a))return 3;
  if(!readbytes(f,after)||!readbytes(f,actual))return 3;
  U reads=0,writes=0,calls=0;
  if(!mode){
   reads=48;writes=40;
   if(get(obj,0)){
    if(!n||get(obj,0)!=0x740100||get(obj,0x28)!=0x740100+8*first||get(obj,0x48)!=0x740100+8*(first+n-1))return 3;
    for(U j=0;j<n;++j)want.at(calls++)=get(table,8*(first+j));
    want.at(calls++)=get(obj,0);reads+=16+8*n+16;
   }else if(n)return 3;
  }else{
   reads=n?136:24;writes=n?120:40;
   if(n){want[0]=0x760100;calls=1;}
  }
  if(rd!=reads||wr!=writes||events!=calls||freed!=want||after!=obj||actual!=table){std::cerr<<"mismatch "<<std::hex<<v<<" "<<seed<<" reads "<<rd<<"/"<<reads<<" writes "<<wr<<"/"<<writes<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
