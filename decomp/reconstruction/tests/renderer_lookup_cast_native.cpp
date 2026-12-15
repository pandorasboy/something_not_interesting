#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
struct T{U target;bool particle;};
static const std::map<U,T> targets{{0xffce50,{0xfd0900,false}},{0xffcf18,{0xfd1080,true}},{0xffcf68,{0xfd121c,true}},{0xffecb0,{0xffed00,true}},{0x100b04c,{0x1009bf8,false}},{0x100facc,{0x100f1c4,false}},{0x100fe14,{0x1010090,false}},{0x1015558,{0x1015b30,false}},{0x101578c,{0x1015c2c,true}},{0x10157dc,{0x1015e10,true}},{0x120ab84,{0x120a0dc,false}}};
static std::int64_t signed32(U x){return x<0x80000000ULL?static_cast<std::int64_t>(x):static_cast<std::int64_t>(x)-0x100000000LL;}
static U compared(const std::string& a,const std::string& b){
 U n=0;while(2*n+2<=a.size()&&2*n+2<=b.size()){++n;if(a.substr(2*n-2,2)!=b.substr(2*n-2,2)||a.substr(2*n-2,2)=="00")return n;}
 return 0;
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-renderer-lookup-cast-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,bias,data,old,key,empty,kind;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>bias>>data>>old>>key>>empty>>kind)||seed>=32||!targets.count(v)||!seen.emplace(v,seed).second||bias!=0x40000000ULL+((seed&1)<<32)||key>0xffffffff||empty>1||kind>2)return 3;
  roots.insert(v);std::array<U,3> keys{},values{};std::array<U,11> want{};
  for(auto& x:keys)if(!(f>>x)||x>0xffffffff)return 3;
  for(auto& x:values)if(!(f>>x))return 3;
  for(auto& x:want)if(!(f>>x))return 3;
  std::string source,dest,dynamic;if(!(f>>source>>dest>>dynamic))return 3;
  if((kind==0&&dynamic!=dest)||(kind==1&&(dynamic==dest||dynamic==source))||(kind==2&&dynamic!=source)||signed32(keys[0])>=signed32(keys[1])||signed32(keys[1])>=signed32(keys[2]))return 3;
  U lookup=0,visits=0;bool match=false;
  if(data&&!empty){
   visits=2;
   for(unsigned j=0;j<3;++j)if(keys[j]==key){lookup=values[j];match=true;}
  }
  const U cast=kind==0?lookup:0,stored=targets.at(v).particle?data:old;
  const U calls=lookup&&kind==1?2:0,chars=calls?compared(dynamic,dest)+compared(dynamic,source):0;
  if(calls&&!chars)return 3;
  const U pc=cast?bias+targets.at(v).target:0x600000;
  const U x0=targets.at(v).particle&&!data?0x720100:cast;
  const U flags=!data?(seed/2)<<28:lookup?0x60000000:match?0x20000000:0x60000000;
  const U reads=16+(targets.at(v).particle?0:8)+(data?20+12*visits+8*U(match):0)+(lookup?(kind==0?196:kind==1?305:160):0);
  const U writes=16+(targets.at(v).particle?8:0)+(lookup?(kind==0?128:kind==1?200:104):0);
  if(want[0]!=pc||want[1]!=x0||want[2]!=stored||want[3]!=lookup||want[4]!=cast||want[5]!=visits||want[6]!=calls||want[7]!=chars||want[8]!=reads||want[9]!=writes||want[10]!=flags)return 1;
 }
 if(!f.eof()||roots.size()!=targets.size()||seen.size()!=targets.size()*32)return 3;
 for(auto v:roots)for(U s=0;s<32;++s)if(!seen.count({v,s}))return 3;
 std::cout<<roots.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
