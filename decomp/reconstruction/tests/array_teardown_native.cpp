#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
using W=std::uint64_t;
template<std::size_t N> using Bytes=std::array<unsigned,N>;
template<std::size_t N> W get(const Bytes<N>& a,unsigned off,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(a.at(off+i))<<(8*i);return x;}
template<std::size_t N> void put(Bytes<N>& a,unsigned off,W x,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=unsigned((x>>(8*i))&255);}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;if(!std::getline(f,magic)||magic!="gt403-array-teardown-v1")return 2;
 std::map<W,std::set<W>> seen;W v,seed,writer,ref;f>>std::hex;
 while(f>>v>>seed>>writer>>ref){
  if(seed>=32||!ref||!writer||!seen[v].insert(seed).second)return 3;
  Bytes<128> a{},want{};Bytes<32> c0{},c1{},w0{},w1{};Bytes<1024> heap{},wh{};
  auto read=[&](auto& b){for(auto& x:b)if(!(f>>x)||x>255)return false;return true;};
  if(!read(a)||!read(c0)||!read(c1)||!read(heap)||!read(want)||!read(w0)||!read(w1)||!read(wh))return 5;
  unsigned field;W src=0xc00100,line=0x17+seed*3;W bias=0x40000000+((seed&1)<<32);
  auto release=[&](unsigned pos,Bytes<32>& c,W id){W p=get(a,pos,8);if(p){if(p!=id||get(c,8,4)<2)throw 1;put(c,8,get(c,8,4)-1,4);}put(a,pos,0,8);};
  if(v==0x142d760||v==0x1435938){
   unsigned o=v==0x1435938?8:0;field=o+48;src=bias+0x187c8f8;line=127;
   if(o)release(80,c1,0x920100);
   put(a,o,writer,8);release(o+24,c0,0x910100);put(a,o+8,ref,8);
  }else if(v==0x15128ac||v==0x1513968||v==0x15154ac||v==0x151d55c)field=0;
  else return 4;
  W p=get(a,field,8),n=0;put(a,field,0,8);
  std::vector<W> events;
  if(p){
   if(p<0xb00108||p>0xb00140)return 6;
   auto off=unsigned(p-0xb00100);n=get(heap,off-8,4);W pad=get(heap,off-4,4);
   if(pad!=off||n>15)return 6;
   events={1,p-pad,n,6,src,line,p-pad};
  }else events={0,0};
  std::vector<W> actual;for(std::size_t j=0;j<events.size();++j){W x;if(!(f>>x))return 7;actual.push_back(x);}
  if(a!=want||c0!=w0||c1!=w1||heap!=wh||actual!=events){std::cerr<<"mismatch "<<v<<" "<<seed<<"\n";return 7;}
 }
 if(!f.eof()||seen.size()!=6)return 8;
 for(auto& x:seen)if(x.second.size()!=32)return 8;
 std::cout<<"6 distinct roots, 192 native/compiled comparisons passed\n";
}
