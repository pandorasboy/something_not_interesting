#include "gt403/refcounted_base_destructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RefcountedBaseDestructorsModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(!roots||roots>26)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-base-chain-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> sizes;U va,seed,n;f>>std::hex;
 while(f>>va>>seed>>n){
  if(seed>=32||!n||n>3||!seen.emplace(va,seed).second||sizes.emplace(va,n).first->second!=n)return 3;
  std::vector<U> points(n);for(auto& x:points)if(!(f>>x))return 3;
  Bytes a(128),want(128);for(auto p:{&a,&want})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  Destroy(a,points);if(a!=want){std::cerr<<"base destructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||sizes.size()!=roots||seen.size()!=32*roots)return 3;
 std::cout<<roots<<" independent base-chain models, "<<32*roots<<" conditional native/compiled comparisons\n";
}
