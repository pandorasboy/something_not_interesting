#include "gt403/rift_tree_dispose.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::RiftTreeDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-rift-tree-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,point,nt,owned,n;f>>std::hex;
 while(f>>va>>seed>>kind>>point>>nt){
   if((va!=0x1194c48&&va!=0x11959cc&&va!=0x100264c)||kind!=(va==0x1194c48?1U:va==0x11959cc?0U:2U)||nt!=(kind==2?1U:2U)||seed>=64||!seen.emplace(va,seed).second)return 3;
   Fields roots(nt);for(auto& v:roots)if(!(f>>v))return 3;
   if(!(f>>owned>>n)||n>6)return 3;
   Tree nodes;
   for(U i=0;i<n;++i){U at;Node node{};if(!(f>>at>>node[0]>>node[1]>>node[2])||!nodes.emplace(at,node).second)return 3;}
   Bytes a{},want{};for(auto* b:{&a,&want})for(auto& v:*b)if(!(f>>v)||v>255)return 3;
   U count;if(!(f>>count)||count>13)return 3;
   Fields expected(count);for(auto& v:expected)if(!(f>>v))return 3;
   if(Destroy(a,kind,point,roots,owned,nodes)!=expected||a!=want){std::cerr<<"tree dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=192)return 3;
 std::cout<<"3 independent rift-tree-dispose models, 192 conditional native/compiled comparisons\n";
}
