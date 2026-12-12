#include "gt403/refcounted_smartptr_destructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RefcountedSmartptrDestructorsModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(!roots||roots>9)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-refcounted-smartptr-destructors-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,field,ctrl,initial,final;f>>std::hex;
 while(f>>va>>seed>>kind>>field>>ctrl>>initial>>final){
  if(seed>=16||kind>1||!seen.emplace(va,seed).second||kinds.emplace(va,kind).first->second!=kind)return 3;
  Bytes a(128),c(32),want(128),wc(32);for(auto p:{&a,&c,&want,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(kind){if(Get(a,field)!=ctrl)return 3;Destroy(a,c,field,initial,final);}else{if(field!=8||initial||final)return 3;DecRef(a);}
  if(a!=want||c!=wc){std::cerr<<"smartptr destructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||kinds.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent refcounted-smartptr-destructors models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
