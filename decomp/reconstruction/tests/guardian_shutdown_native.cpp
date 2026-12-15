#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
using Bytes=std::vector<unsigned char>;
W get(const Bytes& b,std::size_t o,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(b.at(o+i))<<(8*i);return x;}
void put(Bytes& b,std::size_t o,W x,unsigned n){for(unsigned i=0;i<n;++i)b.at(o+i)=static_cast<unsigned char>(x>>(8*i));}
bool read(std::istringstream& s,Bytes& b){for(auto& x:b){W a;if(!(s>>a)||a>255)return false;x=static_cast<unsigned char>(a);}return true;}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-guardian-shutdown-v1")return 2;
 std::set<std::pair<W,W>> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,royal,live,count,ptr,marker,out0,out1,on;
  if(!(s>>root>>seed>>royal>>live>>count>>ptr>>marker>>out0>>out1>>on)||seed>=32||royal>1||live>1||on>1||!count||count>=0x7fffffff)return 3;
  constexpr W parent=0x11a3c34,rs=0x11a4a94,as=0x11a53d0,rp=0x11a40b0,ap=0x11a4d4c;
  if((root!=parent&&root!=rs&&root!=as&&root!=rp&&root!=ap)||(!live&&root!=parent)||(on&&root!=rp&&root!=ap)||((root==rs||root==rp)&&!royal))return 4;
  Bytes defaults(16),state(136),pool(32*160);
  if(!read(s,defaults)||!read(s,state)||!read(s,pool))return 5;
  std::vector<unsigned> handles;
  if(root==parent)ptr=live?0x500100:0;
  if(live){
   if(root==parent||root==rs||root==as)handles={68,80};
   handles.insert(handles.end(),{8,20,32,56});
   if(root==rp||((root==parent||root==rs||root==as)&&royal))handles.push_back(92);
   if(root==rs||(root==parent&&royal))handles.push_back(104);
  }
  for(auto h:handles){
   W idx=get(state,h,4);if(idx>=32){if(on)return 9;continue;}
   auto p=static_cast<std::size_t>(idx)*160;
   if(get(pool,p+0x70,4)!=get(state,h+8,4)||get(pool,p,4)!=get(state,h+4,4)){if(on)return 9;continue;}
   if(on)continue;
   auto zero=[&](unsigned o,unsigned n){std::fill_n(pool.begin()+static_cast<std::ptrdiff_t>(p+o),n,0);};
   zero(4,1);zero(0x70,4);zero(0x98,4);
   zero(0x2c,1);zero(0x24,1);zero(0x28,4);zero(0x20,4);zero(8,16);zero(0x39,8);zero(0x34,8);zero(0x30,4);zero(0x74,2);zero(0x80,2);zero(0x84,8);zero(0x64,4);zero(0x90,8);
   put(pool,p+0x18,0x100000000ULL,8);put(pool,p+0x5c,0x3f8000003f800000ULL,8);put(pool,p+0x78,0x3f800000,8);
   std::copy(defaults.begin(),defaults.end(),pool.begin()+static_cast<std::ptrdiff_t>(p+0x44));
   put(state,h,0xffffffff,4);
  }
  std::array<W,5> actual{};for(auto& x:actual)if(!(s>>x))return 6;
  Bytes st(136),pp(32*160);W trailing;if(!read(s,st)||!read(s,pp)||s>>trailing)return 6;
  if(actual!=std::array<W,5>{count,ptr,marker,out0,out1}||state!=st||pool!=pp||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}
 }
 if(seen.size()!=160)return 8;
 std::cout<<"5 distinct roots, 160 native/compiled comparisons passed\n";
}
