#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
using W=std::uint64_t;
std::uint32_t bits(float x){std::uint32_t w;std::memcpy(&w,&x,4);return w;}
float val(W x){auto w=static_cast<std::uint32_t>(x);float f;std::memcpy(&f,&w,4);return f;}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-aggregate-offset-v1")return 2;
 const std::set<W> cars={0x2fe,0x382,0x4f8,0x4fa,0x62e,0x726,0x79e,0x7ae,0x8a8,0x8ac,0x8b6,0x950,0x95a,0xbfc,0xe42,0xe52,0x1038,0x1048,0x10a6,0x1214,0x1354,0x126a,0x139e,0x145c,0x152e,0x17e0,0x18e8,0x1b46,0x1c80,0x1c82,0x1f0e,0x1cd8,0x1f52,0x234a,0x22fc,0x22fe,0x22f8,0x24d2,0x24da,0x24e2,0x25b2,0x2908,0x29e0,0x2aee};
 const std::set<W> horses={0x250,0x3f4,0x3fa,0x498,0x49a,0x528,0x7ba,0x8a6,0x962,0xb34,0xba8,0xc2e,0xcb2,0x1010,0x1016,0x1236,0x1394,0x1386,0x139a,0x1cb4,0x145a,0x1796,0x1798,0x1832,0x1834,0x18c2,0x1b36,0x1bbc,0x1bea,0x1d8a,0x1dd8,0x1dda,0x1ee2,0x1f28,0x1f76,0x207a,0x20b0,0x20a4,0x21a0,0x23f8,0x2490,0x24fe,0x2752,0x27fc,0x2808,0x2908,0x2c2e};
 const std::set<W> fixed={0x1d5e,0x1d6a,0xd72,0xe70,0x1360,0x1458,0x24d2,0x25b0,0x29ac,0x1e52,0x1f3a,0x2f8,0x5d8,0x6cc,0x113c,0x113e,0x2360,0x23ae,0x23e0,0x1b54,0x1bce,0x1be8,0xb9e,0xc02,0xc9e,0x29c0,0x2a8a,0x2ba0,0x800,0x810,0xa0e,0x11b8,0x1352,0x1de6,0x1e4c,0x212e,0x226c,0xecc,0x1058};
 const std::set<W> surf={0x12d6,0x12d8,0x12da,0x12dc,0x1b54,0x25b0,0x2896,0x29c0,0x2d96};
 const std::set<W> skate={0x5d8,0x6cc,0x2282,0x22f4,0xc9e,0x137e,0x28a4,0x2a7e,0x6de,0xa0e,0x25b0,0x2896,0x18e4,0x1eee,0x2b84,0x2e80};
 const std::set<W> beds={0x118,0x4e8,0x1810,0x191a,0x2350,0x261c,0x2a38},exclude={0xc9e,0x1b54,0x1d08,0x1ee4,0x24e2,0x2cc0};
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,live,net,id,flag,f1,f2,tf,pose,bed,other,body,hand,feet,scale,lhit,lvalue,cached,hit,empty,nullhit,p0,p1,p2,ox,oy,nx,ny,rx,ry;
  if(!(s>>root>>seed>>live>>net>>id>>flag>>f1>>f2>>tf>>pose>>bed>>other>>body>>hand>>feet>>scale>>lhit>>lvalue>>cached>>hit>>empty>>nullhit>>p0>>p1>>p2>>ox>>oy>>nx>>ny>>rx>>ry)||seed>=32)return 3;
  bool obj=id&&hit&&!empty&&!nullhit;
  bool veh=cars.count(id)||horses.count(id)||(id>=0xe43&&id<0xe52)||(id>=0x1011&&id<0x1016)||(id>=0x2060&&id<0x2067)||fixed.count(id)||(id>=0x15a8&&id<=0x15ce&&((0x4100444401ULL>>(id-0x15a8))&1));
  bool surfing=surf.count(id)||(obj&&(p1||p2))||skate.count(id)||flag;
  bool riding=veh||(obj&&(p0||p1||p2))||surf.count(id)||skate.count(id)||flag;
  bool sleep=pose==9&&beds.count(bed),star=(id==0x23b0||id==0x23b2)&&!f2&&!f1&&hand!=0x10a4&&hand!=0x10c0&&other!=0x2740;
  W n;std::array<W,4> order{};if(!(s>>n)||n>4)return 3;for(auto& q:order)if(!(s>>q))return 3;
  if(root!=0xe266e4)return 4;
  bool spring=false;
  std::array<W,2> want{0,0};
  auto tail=[&](){if(!live||(!f1&&!sleep&&!f2&&(!riding||surfing)&&!exclude.count(id)&&!(spring&&id==0x25b2)))return std::array<W,2>{ox,oy};return std::array<W,2>{0,0};};
  float sx=0.0f,sy=0.0f;
  for(size_t j=0;j<n;++j){
   W q=order[j];spring=q==0x10411f0;
   std::array<W,2> p{0,0};
   if(q==0x1032f0c){p={rx,ry};if(live)p[1]=(other==0x13e0||feet==0x2c3e||(tf&4)||f2||body==0xd88||other==0x2740||surfing||sleep||f1)?0:bits(-4.0f/val(scale));}
   else if(q==0xffc538||q==0x10411f0){if(live&&!star&&(spring||!(tf&0xc0))){if(cached&&lhit&&lvalue)p=tail();else if(!spring)p={nx,ny};}}
   else return 4;
   sx=val(p[0])+sx;sy=val(p[1])+sy;
  }
  want={bits(sx),bits(sy)};
  W x,y,z;if(!(s>>x>>y)||s>>z||want!=std::array<W,2>{x,y}||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<" expected "<<want[0]<<" "<<want[1]<<"\n";return 5;}
 }
 if(seen.size()!=32)return 6;
 std::cout<<"1 distinct root, 32 native/compiled comparisons passed\n";
}
