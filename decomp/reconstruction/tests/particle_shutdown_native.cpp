#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
using Bytes=std::vector<unsigned char>;
W get(const Bytes& b,std::size_t o,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(b.at(o+i))<<(8*i);return x;}
void put(Bytes& b,std::size_t o,W x,unsigned n){for(unsigned i=0;i<n;++i)b.at(o+i)=static_cast<unsigned char>(x>>(8*i));}
bool read(std::istringstream& s,Bytes& b){for(auto& x:b){W a;if(!(s>>a)||a>255)return false;x=static_cast<unsigned char>(a);}return true;}
struct Plan{W getter;bool generic;std::vector<unsigned> handles;};
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-particle-shutdown-v1")return 2;
 const std::map<W,Plan> plans={
 {0x107cd40,{0x107cfcc,true,{8,20,32,44}}},
 {0x114f418,{0x114fce4,true,{8,20,56,68,80,32,44,92}}},
 {0x118db90,{0x118de1c,true,{16,28}}},
 {0x118e764,{0x118e9d4,true,{32,20,8}}},
 {0x119d5b4,{0x119d82c,false,{8,20,32}}},
 {0x11aa29c,{0x11aa5e8,true,{16,28}}},
 {0x11b4900,{0x11b4e64,false,{20,44,56,8,32}}},
 {0x11c8d30,{0x11c93d4,false,{20,8}}},
 {0x11cca70,{0x11ccdd0,true,{20,8}}},
 {0x11d07b8,{0x11d0a08,false,{20,8}}}};
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,kind,live,count,ptr,marker,out0,out1;
  if(!(s>>root>>seed>>kind>>live>>count>>ptr>>marker>>out0>>out1)||seed>=32||kind>1||live>1||!count||count>=0x7fffffff)return 3;
  auto it=plans.find(root);
  if(kind)it=std::find_if(plans.begin(),plans.end(),[&](const auto& p){return p.second.getter==root;});
  if(it==plans.end()||(kind&&!live))return 4;
  Bytes defaults(16),state(128),pool(32*160);
  if(!read(s,defaults)||!read(s,state)||!read(s,pool))return 5;
  if(kind){++count;out0=0x900110;out1=0x900100;}
  else{
   if(it->second.generic)ptr=live?0x500100:0;
   if(live){
    for(auto h:it->second.handles){
     W idx=get(state,h,4);if(idx>=32)continue;
     auto p=static_cast<std::size_t>(idx)*160;
     if(get(pool,p+0x70,4)!=get(state,h+8,4)||get(pool,p,4)!=get(state,h+4,4))continue;
     auto zero=[&](unsigned o,unsigned n){std::fill_n(pool.begin()+static_cast<std::ptrdiff_t>(p+o),n,0);};
     zero(4,1);zero(0x70,4);zero(0x98,4);
     zero(0x2c,1);zero(0x24,1);zero(0x28,4);zero(0x20,4);zero(8,16);zero(0x39,8);zero(0x34,8);zero(0x30,4);zero(0x74,2);zero(0x80,2);zero(0x84,8);zero(0x64,4);zero(0x90,8);
     put(pool,p+0x18,0x100000000ULL,8);put(pool,p+0x5c,0x3f8000003f800000ULL,8);put(pool,p+0x78,0x3f800000,8);
     std::copy(defaults.begin(),defaults.end(),pool.begin()+static_cast<std::ptrdiff_t>(p+0x44));
     put(state,h,0xffffffff,4);
    }
    if(root==0x107cd40)marker=0;
   }
  }
  std::array<W,5> actual{};for(auto& x:actual)if(!(s>>x))return 6;
  Bytes st(128),pp(32*160);W trailing;if(!read(s,st)||!read(s,pp)||s>>trailing)return 6;
  if(actual!=std::array<W,5>{count,ptr,marker,out0,out1}||state!=st||pool!=pp||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}
 }
 if(seen.size()!=640)return 8;
 std::cout<<"20 distinct roots, 640 native/compiled comparisons passed\n";
}
