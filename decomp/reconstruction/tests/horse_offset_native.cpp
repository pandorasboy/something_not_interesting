#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
std::uint32_t bits(float v){std::uint32_t x;std::memcpy(&x,&v,4);return x;}
float fl(W v){std::uint32_t x=static_cast<std::uint32_t>(v);float a;std::memcpy(&a,&x,4);return a;}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-horse-offset-v1")return 2;
 const std::set<W> horses{0x1015fa8,0x101b674};const std::set<W> beds{0x118,0x4e8,0x1810,0x191a,0x2350,0x261c,0x2a38};
 std::set<std::pair<W,W>> seen;unsigned baseCount=0,newCount=0;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,horse,live,net,item,hand,other,flag,flag2,pose,bed,sx,sy,ax,ay,ox,oy;
  if(!(s>>root>>seed>>horse>>live>>net>>item>>hand>>other>>flag>>flag2>>pose>>bed>>sx>>sy>>ax>>ay>>ox>>oy)||!horses.count(horse)||live>1||net>1)return 3;
  const bool base=root==0xfcfaf8;
  if((base&&seed>=64)||(!base&&(root!=horse||seed>=32)))return 4;
  std::vector<W> events;
  auto lookup=[&](){if(net)events.push_back(0xdba1b4);};
  auto star=[&](){
   events.push_back(0xdf1d4c);lookup();
   if(item!=0x23b0){lookup();if(item!=0x23b2)return false;}
   if((flag2&1)||flag)return false;
   lookup();if(hand==0x10a4)return false;
   lookup();if(hand==0x10c0)return false;
   lookup();return other!=0x2740;
  };
  auto offset=[&](){
   events.push_back(horse);
   float negative=horse==0x1015fa8?-4.0f:-7.0f;
   if(!live)return negative;
   if(star()||flag||(flag2&1))return 0.0f;
   events.push_back(0x10e3cb8);
   if(pose!=9)return negative;
   events.push_back(0xb57f38);return beds.count(bed)?0.0f:negative;
  };
  if(base){
   events.push_back(0xfcfaf8);++baseCount;
   if(live){
    events.push_back(0xfd04d8);
    float dy=offset();events.push_back(0xa01494);
    float x=0.0f*fl(sx),y=dy*fl(sy);
    float length=std::sqrt(x*x+y*y);
    if(length>0.0f){ax=bits(x+fl(ax));ay=bits(y+fl(ay));}
   }
  }else{++newCount;ox=bits(0.0f);oy=bits(offset());}
  std::vector<W> want{ax,ay,ox,oy,events.size()};want.insert(want.end(),events.begin(),events.end());
  std::vector<W> actual;W x;while(s>>x)actual.push_back(x);
  if(actual!=want||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 5;}
 }
 if(seen.size()!=128||baseCount!=64||newCount!=64)return 6;
 std::cout<<"2 distinct roots, 64 new native/compiled comparisons and 64 base revalidation comparisons passed\n";
}
