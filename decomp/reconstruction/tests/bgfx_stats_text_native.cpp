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
template<class A>static bool readbytes(std::istream& f,A& a){for(auto& x:a){U n;if(!(f>>n)||n>255)return false;x=static_cast<Byte>(n);}return true;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bgfx-stats-text-v1")return 2;
 const std::map<U,U> roots{{0x16c41cc,0},{0x16ccea0,0},{0x16c4730,1},{0x16cd4f4,1}};
 std::set<std::pair<U,U>> seen;U v,seed,mode,ctx,render,W,H,x,y,w,h,pitch;f>>std::hex;
 const std::array<unsigned,18> off{0xb0,0xb2,0xb4,0xb6,0xd0,0x58,0x5a,0x5c,0x5e,0x60,0x62,0x64,0x66,0x68,0x6a,0x6c,0x70,0x78};
 while(f>>v){
  if(!(f>>seed>>mode>>ctx>>render>>W>>H>>x>>y>>w>>h>>pitch)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second||W>64||H>4||pitch!=128||W*H>256)return 3;
  std::array<U,18> vals{};for(auto& a:vals)if(!(f>>a))return 3;
  std::array<Byte,512> src{},dest{},after{};if(!readbytes(f,src)||!readbytes(f,dest))return 3;
  U value,rd,wr,events;if(!(f>>value>>rd>>wr>>events)||!readbytes(f,after))return 3;
  U want=0,reads=0,writes=0;
  if(mode==0){
   want=render+0x17e1528;reads=24+24+32+8+4+8+22+16;writes=24+8+8+22+16;
   for(unsigned j=0;j<vals.size();++j){unsigned n=j==4||j>=16?8:2;for(unsigned k=0;k<n;++k)dest.at(off[j]+k)=static_cast<Byte>(vals[j]>>(8*k));}
  }else{
   reads=72+24+32+2;writes=72;
   if(x<W){reads+=2;if(y<H){const U cw=std::min(w,W-x),ch=std::min(h,H-y);if(cw&&ch){reads+=8+2*cw*ch;writes+=2*cw*ch;for(U row=0;row<ch;++row)for(U col=0;col<cw;++col){auto a=row*pitch+2*col,b=2*((y+row)*W+x+col);dest.at(b)=src.at(a+1);dest.at(b+1)=src.at(a);}}}}
  }
  if(value!=want||rd!=reads||wr!=writes||events!=2||dest!=after){std::cerr<<"mismatch "<<std::hex<<v<<" "<<seed<<" reads "<<rd<<"/"<<reads<<" writes "<<wr<<"/"<<writes<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
