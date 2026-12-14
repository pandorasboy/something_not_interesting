#include "gt403/renderer_deleting_frontier.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::RendererDeletingFrontierModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const U roots=std::stoull(argv[2]);if(!roots||roots>25)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-renderer-deleting-frontier-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> addresses;U va,seed,kind,deleting,base,receiver,point,root,n;f>>std::hex;
 while(f>>va>>seed>>kind>>deleting >>base>>receiver>>point>>root>>n){
   if(kind>2||deleting>1||seed>=32||n>3||!seen.emplace(va,seed).second)return 3;
   addresses.insert(va);Tree nodes;
   for(U i=0;i<n;++i){U at;gt403::RendererDeletingFrontierModel::Node node{};if(!(f>>at>>node[0]>>node[1])||!nodes.emplace(at,node).second)return 3;}
   Bytes a(0x280),want(0x280);
   for(auto p:{&a,&want})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
   U count;if(!(f>>count)||count>19)return 3;std::vector<U> free_args(count);for(auto& x:free_args)if(!(f>>x))return 3;
   if(Destroy(a,kind,deleting,base,receiver,point,root,nodes)!=free_args||a!=want){std::cerr<<"avatar extra deleting mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||addresses.size()!=roots||seen.size()!=32*roots)return 3;
 std::cout<<roots<<" independent avatar-extra-deleting-families models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
