#include "gt403/particle_constructor.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleConstructorModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-constructor-v1")return 2;
 std::set<U> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  if(va!=0xfbaf70||kind!=0||seed>=32||!seen.insert(seed).second)return 3;
  U fresh,vptr,constant;Bytes a{},want{};Array b{},want_b{};
  if(!(f>>fresh>>vptr>>constant))return 3;
  for(auto& v:a)if(!(f>>v)||v>255)return 3;
  for(auto& v:b)if(!(f>>v)||v>255)return 3;
  for(auto& v:want)if(!(f>>v)||v>255)return 3;
  for(auto& v:want_b)if(!(f>>v)||v>255)return 3;
  Construct(a,b,fresh,vptr,constant);
  if(a!=want||b!=want_b){std::cerr<<"mismatch "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=32)return 3;
 std::cout<<"1 independent particle-constructor models, "<<total<<" conditional native/compiled comparisons\n";
}
