#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using W=std::uint64_t;
template<std::size_t N> using Bytes=std::array<unsigned,N>;
template<std::size_t N> W get(const Bytes<N>& a,unsigned off,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(a.at(off+i))<<(8*i);return x;}
template<std::size_t N> void put(Bytes<N>& a,unsigned off,W x,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=unsigned((x>>(8*i))&255);}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;if(!std::getline(f,magic)||magic!="gt403-member-ownership-v1")return 2;
 std::map<W,std::set<W>> seen;W v,seed,ref;f>>std::hex;
 while(f>>v>>seed>>ref){
  if(seed>=32||!ref||!seen[v].insert(seed).second)return 3;
  unsigned field;
  switch(v){case 0x155332c:case 0x16abec0:case 0x16ab9c8:field=16;break;case 0x16a0368:field=32;break;default:return 4;}
  Bytes<128> a{},want{};Bytes<32> c{},wc{};
  auto read=[&](auto& b){for(auto& x:b)if(!(f>>x)||x>255)return false;return true;};
  if(!read(a)||!read(c)||!read(want)||!read(wc))return 5;
  W ptr=get(a,field,8);if(ptr&&ptr!=0x900100)return 6;
  if(ptr){W n=get(c,8,4);if(n<2||n>0x7fffffff)return 6;put(c,8,n-1,4);}
  put(a,field,0,8);put(a,0,ref,8);
  if(field==32)put(a,16,ref,8);
  if(a!=want||c!=wc){std::cerr<<"mismatch "<<v<<" "<<seed<<"\n";return 7;}
 }
 if(!f.eof()||seen.size()!=4)return 8;
 for(auto& x:seen)if(x.second.size()!=32)return 8;
 std::cout<<"4 distinct roots, 128 native/compiled comparisons passed\n";
}
