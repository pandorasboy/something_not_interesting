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
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-transform-v1")return 2;
 const std::map<U,U> roots{{0x16c3358,0},{0x16cf654,0},{0x16cbd0c,1},{0x16d032c,1}};
 std::set<std::pair<U,U>> seen;U v,seed,mode,old,count,nonnull,size;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>mode>>old>>count>>nonnull>>size)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second||old>65535||count>8||nonnull>1||size!=std::min<U>(512,(65536-old)*64-32))return 3;
  std::array<Byte,512> src{};std::vector<Byte> dest(size),after(size);std::array<Byte,128> encoder{},actual{};
  if(!readbytes(f,src)||!readbytes(f,dest)||!readbytes(f,encoder))return 3;
  U value,next,rd,wr,ir,iw,events;if(!(f>>value>>next>>rd>>wr>>ir>>iw>>events)||!readbytes(f,after)||!readbytes(f,actual))return 3;
  const U index=nonnull?old:0,total=nonnull?std::min<U>(65535,old+count):old,n=64*(total-old);
  if(n>size)return 3;
  std::copy_n(src.begin(),n,dest.begin());
  for(unsigned j=0;j<4;++j)encoder[0x54+j]=static_cast<Byte>(index>>(8*j));
  for(unsigned j=0;j<2;++j)encoder[0x72+j]=static_cast<Byte>(count>>(8*j));
  if(value!=index||next!=total||rd!=32+16*mode+28*nonnull||wr!=38+4*nonnull||ir!=n||iw!=n||events!=nonnull||after!=dest||actual!=encoder){std::cerr<<"mismatch "<<std::hex<<v<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
