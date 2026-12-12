#include "gt403/async_result_copy_families.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::AsyncResultCopyFamiliesModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(!roots||roots>140)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-async-result-copy-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,point;f>>std::hex;
 while(f>>va>>seed>>kind>>point){
  if(seed>=16||kind>1||!seen.emplace(va,seed).second||kinds.emplace(va,kind).first->second!=kind)return 3;
  Bytes dst(128),src(128),a(32),b(32),want(128),ws(128),wa(32),wb(32);
  for(auto p:{&dst,&src,&a,&b,&want,&ws,&wa,&wb})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(kind)CopyDerived(dst,src,a,b,point);else CopyResult(dst,src,a,b,point);
  if(dst!=want||src!=ws||a!=wa||b!=wb){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||kinds.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent async-result-copy-families models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
