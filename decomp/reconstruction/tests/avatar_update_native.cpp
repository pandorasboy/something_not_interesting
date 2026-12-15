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
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-avatar-update-v1")return 2;
 const std::set<W> roots{0xfcfaf8,0x107c730,0x1113c88,0x114fc9c,0x118ddd4,0x118e210,0x119d7e4,0x11a3fac,0x11aa4e0,0x11b40d4,0x11c938c,0x11ccd78,0x11d09c0};
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,table,ptr,f0,f1,vx,vy,sx,sy,ax,ay,get,off;
  if(!(s>>root>>seed>>table>>ptr>>f0>>f1>>vx>>vy>>sx>>sy>>ax>>ay>>get>>off)||!roots.count(root)||seed>=32||!get||!off)return 3;
  const bool horse=table==0x1015fa8||table==0x101b674;
  const bool base=root==0xfcfaf8;
  if((!base&&(table!=root||!ptr||horse))||(base&&table!=root&&!horse)||(!horse&&(vx||vy))||(ptr!=0&&ptr!=0x800100))return 4;
  if(horse&&(vx||(vy!=0&&vy!=bits(table==0x1015fa8?-4.0f:-7.0f))))return 4;
  std::vector<W> events;
  if(ptr){
   if(horse)events.insert(events.end(),{0,get,0x710100,ptr,vx,vy});
   float x=fl(vx)*fl(sx),y=fl(vy)*fl(sy);
   float length=std::sqrt(x*x+y*y);
   if(length>0.0f){ax=bits(x+fl(ax));ay=bits(y+fl(ay));}
  }
  bool transformed=(f1&0x40)!=0||(f1&0x9c0c00)!=0||(f0&0x80000)!=0||(f1&0x200000)!=0;
  if(!base&&transformed)events.insert(events.end(),{1,off,0x710100,ptr,0,0});
  std::vector<W> want{ax,ay,events.size()/6};want.insert(want.end(),events.begin(),events.end());
  std::vector<W> actual;W x;while(s>>x)actual.push_back(x);
  if(actual!=want||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 5;}
 }
 if(seen.size()!=416)return 6;
 std::cout<<"13 distinct roots, 416 native/compiled comparisons passed\n";
}
