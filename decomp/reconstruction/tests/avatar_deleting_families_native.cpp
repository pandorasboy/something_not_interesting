#include "gt403/avatar_deleting_families.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::AvatarDeletingFamiliesModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const U roots=std::stoull(argv[2]);if(roots<200||roots>303)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-avatar-deleting-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,base,point,root,n;std::array<U,2> owned{};f>>std::hex;
 while(f>>va>>seed>>kind>>base>>point>>root>>owned[0]>>owned[1]>>n){
   if(kind>4||seed>=16||n>3||!seen.emplace(va,seed).second)return 3;
   auto r=kinds.emplace(va,kind);if(r.first->second!=kind)return 3;
   Tree nodes;
   for(U i=0;i<n;++i){U at;Node node{};if(!(f>>at>>node[0]>>node[1])||!nodes.emplace(at,node).second)return 3;}
   Bytes a{},want{};
   for(auto& x:a)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   U count;if(!(f>>count)||count>6)return 3;std::vector<U> free_args(count);for(auto& x:free_args)if(!(f>>x))return 3;
   if(Destroy(a,kind,base,point,root,owned,nodes)!=free_args||a!=want){std::cerr<<"avatar deleting mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||kinds.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent avatar-deleting-families models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
