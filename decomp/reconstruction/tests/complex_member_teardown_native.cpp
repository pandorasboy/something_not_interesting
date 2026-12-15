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
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-complex-member-teardown-v1")return 2;
 std::set<std::pair<W,W>> seen;std::set<W> roots;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ref;std::array<W,5> ctrl{};
  if(!(s>>root>>seed>>ref>>ctrl[0]>>ctrl[1]>>ctrl[2]>>ctrl[3]>>ctrl[4])||seed>=32||!ref)return 3;
  Bytes b(928);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  W member=root;bool wrapper=true;
  switch(root){case 0x169ed08:member=0x14fd040;break;case 0x16a2cd8:member=0x16aafd0;break;case 0x16ab214:member=0x14b2c20;break;default:wrapper=false;break;}
  unsigned off=wrapper?16:0;
  std::vector<unsigned> fields,vecs,trees;
  switch(member){
   case 0x14fd040:fields={120,96,88,72,56,40,16,8};vecs={160,136};put(b,off+104,ref,8);break;
   case 0x16aafd0:fields={360};trees={664,616,464,416,176,128,80,32};put(b,off,ref,8);break;
   case 0x148501c:trees={72,24};break;
   case 0x14b2c20:fields={80,64};trees={32};break;
   case 0x1413608:fields={56};trees={24};break;
   default:return 4;
  }
  for(unsigned o:vecs){o+=off;for(unsigned j=0;j<24;++j)if(b.at(o+j))return 5;}
  for(unsigned o:trees){o+=off;if(get(b,o,8)||get(b,o+24,8))return 5;}
  for(unsigned o:fields){
   if(wrapper)o+=16;
   W p=get(b,o,8);put(b,o,0,8);
   if(p){auto i=std::find(ctrl.begin(),ctrl.end(),p);if(i==ctrl.end())return 5;auto off=768+32*static_cast<std::size_t>(i-ctrl.begin())+8;W n=get(b,off,4);if(n<2)return 5;put(b,off,n-1,4);}
  }
  if(wrapper)put(b,0,ref,8);
  Bytes actual;W x;while(s>>x){if(x>255)return 6;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}roots.insert(root);
 }
 if(roots.size()!=8||seen.size()!=256)return 8;
 std::cout<<"8 distinct roots, 256 native/compiled comparisons passed\n";
}
