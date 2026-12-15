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
 if(!std::getline(f,magic)||magic!="gt403-bgfx-locked-state-v1")return 2;
 const std::map<U,U> roots{{0x16c5984,0},{0x16cd990,0},{0x16c6388,1},{0x16cda8c,1},{0x16cb060,2},{0x16cec30,2},{0x16cb228,3},{0x16cec88,3}};
 const std::array<U,16> counts{0,1,2,3,7,8,15,16,31,32,63,4,0,1,17,62};
 std::set<std::pair<U,U>> seen;U v,seed,bias,mode,ctx,count,handle,src,sp,old;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>mode>>ctx>>count>>handle>>src>>sp>>old)||seed>=32||!roots.count(v)||mode!=roots.at(v)||!seen.emplace(v,seed).second)return 3;
  const auto m=seed/2;const bool palette=mode==3;
  if(bias!=0x40000000ULL+((seed&1)<<32)||ctx!=0x10000000+(m%4)*0x100000||count!=(palette?m:counts[m])||src!=0x730100+16*(m%4))return 3;
  std::array<Byte,256> before{},after{};std::array<Byte,16> color{};
  if(!readbytes(f,before)||!readbytes(f,color))return 3;
  U value,rd,wr,ir,iw,events,held;if(!(f>>value>>rd>>wr>>ir>>iw>>events>>held)||!readbytes(f,after))return 3;
  bool locked=false;U calls=0;
  auto lock=[&]{if(locked)return false;locked=true;++calls;return true;};
  auto unlock=[&]{if(!locked)return false;locked=false;++calls;return true;};
  if(!lock())return 1;
  U expected=0;
  if(palette){
   if((handle&255)!=count||count>=16)return 3;
   std::copy(color.begin(),color.end(),before.begin()+16*count);++calls;expected=2;
  }else{
   if(old!=count||count>=64)return 3;
   const auto h=static_cast<std::uint16_t>(handle);
   before[2*count]=static_cast<Byte>(h);before[2*count+1]=static_cast<Byte>(h>>8);expected=count+1;
  }
  if(!unlock()||value!=expected||after!=before||rd!=(palette?96:74)||wr!=(palette?41:36)||ir!=(palette?16:0)||iw!=ir||events!=calls||held!=U(locked))return 1;
 }
 if(!f.eof()||seen.size()!=roots.size()*32)return 3;
 for(auto const& p:roots)for(U s=0;s<32;++s)if(!seen.count({p.first,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
