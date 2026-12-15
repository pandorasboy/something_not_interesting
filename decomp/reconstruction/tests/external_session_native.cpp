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
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-external-session-v1")return 2;
 std::set<std::pair<W,W>> seen;std::set<W> roots;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ref;std::array<W,3> ctrl{};
  if(!(s>>root>>seed>>ref>>ctrl[0]>>ctrl[1]>>ctrl[2])||seed>=32||!ref||(root!=0x145ecf0&&root!=0x16a01ac))return 3;
  Bytes b(224);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  bool wrapper=root==0x16a01ac;unsigned delta=wrapper?16:0;
  put(b,56+delta,ref,8);
  for(unsigned o:{48u,32u,8u}){
   o+=delta;W p=get(b,o,8);put(b,o,0,8);
   if(p){auto i=std::find(ctrl.begin(),ctrl.end(),p);if(i==ctrl.end())return 5;auto off=128+32*static_cast<std::size_t>(i-ctrl.begin())+8;W n=get(b,off,4);if(n<2)return 5;put(b,off,n-1,4);}
  }
  if(wrapper)put(b,0,ref,8);
  Bytes actual;W x;while(s>>x){if(x>255)return 6;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}roots.insert(root);
 }
 if(roots.size()!=2||seen.size()!=64)return 8;
 std::cout<<"2 distinct roots, 64 native/compiled comparisons passed\n";
}
