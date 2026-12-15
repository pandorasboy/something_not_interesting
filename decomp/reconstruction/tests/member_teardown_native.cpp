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
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-member-teardown-v1")return 2;
 std::set<std::pair<W,W>> seen;std::set<W> roots;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ref;std::array<W,3> ctrl{};
  if(!(s>>root>>seed>>ref>>ctrl[0]>>ctrl[1]>>ctrl[2])||seed>=32||!ref)return 3;
  Bytes b(224);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  bool wrapper=root!=0x14e6ab0;std::vector<unsigned> fields;unsigned clear=0;
  switch(root){
   case 0x1544424:case 0x16aa848:case 0x14e6ab0:fields={64,56,48,32,16};clear=40+(wrapper?16:0);break;
   case 0x169f1a8:case 0x169f23c:case 0x169f2d0:case 0x169f92c:case 0x169f9c0:case 0x169fa54:case 0x169fae8:case 0x169fff0:case 0x16a0084:case 0x16a2560:case 0x16a2afc:case 0x16ac314:case 0x16abaf4:if(get(b,32,8)!=0||get(b,56,8)!=0)return 5;break;
   case 0x169ebe0:case 0x169ec74:case 0x16a075c:case 0x16a0d38:if(get(b,40,8)!=0||get(b,64,8)!=0)return 5;break;
   default:return 4;
  }
  if(clear)put(b,clear,0,1);
  for(unsigned o:fields){
   if(wrapper)o+=16;
   W p=get(b,o,8);put(b,o,0,8);
   if(p){auto i=std::find(ctrl.begin(),ctrl.end(),p);if(i==ctrl.end())return 5;auto off=128+32*static_cast<std::size_t>(i-ctrl.begin())+8;W n=get(b,off,4);if(n<2)return 5;put(b,off,n-1,4);}
  }
  if(wrapper)put(b,0,ref,8);
  Bytes actual;W x;while(s>>x){if(x>255)return 6;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}roots.insert(root);
 }
 if(roots.size()!=20||seen.size()!=640)return 8;
 std::cout<<"20 distinct roots, 640 native/compiled comparisons passed\n";
}
