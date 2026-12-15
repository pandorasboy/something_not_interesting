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
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-vector-member-teardown-v1")return 2;
 std::set<std::pair<W,W>> seen;std::set<W> roots;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ref;std::array<W,3> ctrl{};
  if(!(s>>root>>seed>>ref>>ctrl[0]>>ctrl[1]>>ctrl[2])||seed>=32||!ref)return 3;
  Bytes b(448);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  W member=root;bool wrapper=true;
  switch(root){
   case 0x169eb4c:member=0x1501d80;break;
   case 0x169f080:member=0x14fb318;break;
   case 0x169f520:member=0x14b6f40;break;
   case 0x169f648:member=0x1490604;break;
   case 0x16a02d4:member=0x148f530;break;
   case 0x16a78e4:member=0x15ceee8;break;
   case 0x16a0240:member=0x165491c;break;
   case 0x169fe34:member=0x1457680;break;
   default:wrapper=false;break;
  }
  std::vector<unsigned> fields,vecs;std::vector<std::pair<unsigned,unsigned>> nulls;
  switch(member){
   case 0x1501d80:case 0x14b6f40:vecs={8};break;
   case 0x14fb318:fields={40};vecs={8};break;
   case 0x1490604:fields={80,64,48,16,8};vecs={24};nulls={{104,8}};break;
   case 0x148f530:fields={96,80,64,48,16,8};vecs={24};nulls={{120,8}};break;
   case 0x15ceee8:vecs={48,24,0};break;
   case 0x165491c:nulls={{0,40}};break;
   case 0x14574c0:fields={16,0};vecs={32};break;
   case 0x1457354:fields={96,80,64,48,32,16,0};break;
   case 0x1457680:fields={280,232,216,200,184,168,152,136,120,104,88,72,56,48,32,24,16};vecs={248};break;
   default:return 4;
  }
  for(unsigned o:vecs){if(wrapper)o+=16;for(unsigned j=0;j<24;++j)if(b.at(o+j))return 5;}
  for(auto p:nulls){if(wrapper)p.first+=16;for(unsigned j=0;j<p.second;++j)if(b.at(p.first+j))return 5;}
  for(unsigned o:fields){
   if(wrapper)o+=16;
   W p=get(b,o,8);put(b,o,0,8);
   if(p){auto i=std::find(ctrl.begin(),ctrl.end(),p);if(i==ctrl.end())return 5;auto off=352+32*static_cast<std::size_t>(i-ctrl.begin())+8;W n=get(b,off,4);if(n<2)return 5;put(b,off,n-1,4);}
  }
  if(wrapper)put(b,0,ref,8);
  Bytes actual;W x;while(s>>x){if(x>255)return 6;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}roots.insert(root);
 }
 if(roots.size()!=15||seen.size()!=480)return 8;
 std::cout<<"15 distinct roots, 480 native/compiled comparisons passed\n";
}
