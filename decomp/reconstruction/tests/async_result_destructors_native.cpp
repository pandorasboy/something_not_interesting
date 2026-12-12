#include "gt403/async_result_destructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::AsyncResultDestructorsModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(!roots||roots>73)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-async-result-destructors-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,ctrl,initial,final,point;f>>std::hex;
 while(f>>va>>seed>>kind>>ctrl>>initial>>final>>point){
  if(seed>=16||kind>1||!seen.emplace(va,seed).second||kinds.emplace(va,kind).first->second!=kind)return 3;
  Bytes a(128),i(128),c(32),want(128),wi(128),wc(32);for(auto p:{&a,&i,&c,&want,&wi,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(kind){if(Get(a,16)!=ctrl)return 3;DestroyResult(a,i,c,initial,final,point);}else{if(ctrl||initial!=final)return 3;DestroyBase(a,i,initial,final,point);}
  if(a!=want||i!=wi||c!=wc){std::cerr<<"async result destructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||kinds.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent async-result-destructors models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
