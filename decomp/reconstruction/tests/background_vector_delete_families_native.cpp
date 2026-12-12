#include "gt403/background_vector_delete_families.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BackgroundVectorDeleteFamiliesModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(roots<37||roots>52)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-background-vector-delete-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,base,sound,bg,sent;f>>std::hex;
 while(f>>va>>seed>>kind>>base>>sound>>bg>>sent){
  if(seed>=16||kind>4||!seen.emplace(va,seed).second||kinds.emplace(va,kind).first->second!=kind)return 3;
  Bytes a(0x280),c(32),want(0x280),wc(32);
  for(auto p:{&a,&c,&want,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  U n;if(!(f>>n)||n>4)return 3;std::vector<U> events(n);for(auto& x:events)if(!(f>>x))return 3;
  if(Release(a,c,kind,base,sound,bg,sent)!=events||a!=want||c!=wc){std::cerr<<"background vector delete mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||kinds.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent background-vector-delete-families models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
