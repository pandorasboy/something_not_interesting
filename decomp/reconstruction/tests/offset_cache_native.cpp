#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
using W=std::uint64_t;
template<size_t N> bool load(std::istringstream& s,std::array<W,N>& a){for(auto& x:a)if(!(s>>x))return false;return true;}
template<size_t N> bool contains(const std::array<W,N>& a,W x){return std::find(a.begin(),a.end(),x)!=a.end();}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-offset-cache-v1")return 2;
 const std::set<W> fixed={0x1d5e,0x1d6a,0xd72,0xe70,0x1360,0x1458,0x24d2,0x25b0,0x29ac,0x1e52,0x1f3a,0x2f8,0x5d8,0x6cc,0x113c,0x113e,0x2360,0x23ae,0x23e0,0x1b54,0x1bce,0x1be8,0xb9e,0xc02,0xc9e,0x29c0,0x2a8a,0x2ba0,0x800,0x810,0xa0e,0x11b8,0x1352,0x1de6,0x1e4c,0x212e,0x226c,0xecc,0x1058};
 const std::set<W> surf={0x12d6,0x12d8,0x12da,0x12dc,0x1b54,0x25b0,0x2896,0x29c0,0x2d96};
 const std::set<W> skate={0x5d8,0x6cc,0x2282,0x22f4,0xc9e,0x137e,0x28a4,0x2a7e,0x6de,0xa0e,0x25b0,0x2896,0x18e4,0x1eee,0x2b84,0x2e80};
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,id,flag,net,empty,cache,car,horse;
  std::array<W,3> keys{},values{},pred{};
  std::array<W,44> cars{};std::array<W,48> horses{};
  if(!(s>>root>>seed>>id>>flag>>net>>empty)||!load(s,keys)||!load(s,values)||!load(s,pred)||!(s>>cache>>car>>horse)||!load(s,cars)||!load(s,horses)||seed>=32||flag>1||net>1||empty>1)return 3;
  W obj=0; if(id&&!empty)for(size_t j=0;j<3;++j)if(keys[j]==id)obj=values[j];
  bool veh=contains(cars,id)||contains(horses,id)||(id>=0xe43&&id<0xe52)||(id>=0x1011&&id<0x1016)||(id>=0x2060&&id<0x2067)||fixed.count(id)||(id>=0x15a8&&id<=0x15ce&&((0x4100444401ULL>>(id-0x15a8))&1));
  W want;
  switch(root){
   case 0xfe75f0:want=cache;break;
   case 0xfe76f8:want=obj;break;
   case 0xb5144c:want=car;break;
   case 0xb51c80:want=horse;break;
   case 0xb53f60:want=veh;break;
   case 0xe08924:want=veh||(obj&&(pred[0]||pred[1]||pred[2]))||surf.count(id)||skate.count(id)||flag;break;
   case 0xe08a00:want=surf.count(id)||(obj&&(pred[1]||pred[2]))||skate.count(id)||flag;break;
   default:return 4;
  }
  W actual,extra;if(!(s>>actual)||s>>extra||actual!=want||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<" expected "<<want<<"\n";return 5;}
 }
 if(seen.size()!=224)return 6;
 std::cout<<"7 distinct roots, 224 native/compiled comparisons passed\n";
}
