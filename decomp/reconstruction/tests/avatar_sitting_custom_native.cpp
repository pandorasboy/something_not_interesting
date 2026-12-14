#include "gt403/avatar_sitting_custom.hpp"
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AvatarSittingCustomModel;
using U=std::uint64_t;
static float F(U v){std::uint32_t x=static_cast<std::uint32_t>(v);float f;std::memcpy(&f,&x,4);return f;}
static U B(float f){std::uint32_t x;std::memcpy(&x,&f,4);return x;}
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=1)return 1;
 std::ifstream f(argv[1]);std::string magic;
 if(!(f>>magic)||magic!="gt403-avatar-sitting-custom-v1")return 2;
 f>>std::hex;std::set<U> seen;U va,seed,flag,present,face,item;
 while(f>>va){
  if(va!=0xfcfb94||!(f>>seed>>flag>>present>>face>>item)||seed>=128||flag>1||present>1||face>1||item>0xffff||!seen.insert(seed).second)return 3;
  std::array<U,9> a{};for(auto& x:a)if(!(f>>x)||x>0xffffffff)return 4;
  U x,y,n;if(!(f>>x>>y>>n)||n!=flag+flag*present)return 5;
  if(flag){U target,arg,z,ret;if(!(f>>target>>arg>>z>>ret)||target!=0xda4df4||arg!=0xe00100||z||ret!=(present?0xd00100:0))return 6;}
  if(flag&&present){U target,arg,z,ret;if(!(f>>target>>arg>>z>>ret)||target!=0xb6f83c||arg!=0xd00100||z||ret!=(item|((seed+1)<<16)))return 7;}
  const auto p=Calculate(flag,present,face,static_cast<unsigned>(item),{F(a[0]),F(a[1])},{F(a[2]),F(a[3]),F(a[4]),F(a[5])},F(a[6]),F(a[7]),F(a[8]));
  if(B(p[0])!=x||B(p[1])!=y){std::cerr<<"sitting mismatch "<<seed<<" "<<std::hex<<B(p[0])<<" "<<B(p[1])<<" expected "<<x<<" "<<y<<"\n";return 8;}
 }
 if(!f.eof()||seen.size()!=128)return 9;
 std::cout<<"models=1 comparisons=128\n";
}
