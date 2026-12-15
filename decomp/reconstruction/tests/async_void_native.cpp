#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
using Bytes=std::vector<unsigned char>;
W get(const Bytes& b,std::size_t o,unsigned n){W x=0;for(unsigned i=0;i<n;++i)x|=W(b.at(o+i))<<(8*i);return x;}
void put(Bytes& b,std::size_t o,W x,unsigned n){for(unsigned i=0;i<n;++i)b.at(o+i)=static_cast<unsigned char>(x>>(8*i));}
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-async-void-v1")return 2;
 std::set<W> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,kind,ctrl,initial,final,implvp;
  if(!(s>>root>>seed>>kind>>ctrl>>initial>>final>>implvp)||root!=0x14527fc||kind!=1||seed>=32||!initial||!final||!implvp||(ctrl!=0&&ctrl!=0x900100))return 3;
  Bytes b(288);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  if(get(b,0,8)!=initial||get(b,8,8)!=0xa00100||get(b,16,8)!=ctrl||get(b,128,8)!=implvp||get(b,128+0x68,8)!=0)return 4;
  put(b,0,final,8);put(b,8,0,8);put(b,16,0,8);
  W count=get(b,136,4);if(count<2)return 5;put(b,136,count-1,4);
  if(ctrl){count=get(b,264,4);if(count<2)return 5;put(b,264,count-1,4);}
  Bytes actual;W x;while(s>>x){if(x>255)return 6;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert(seed).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}
 }
 if(seen.size()!=32)return 8;
 std::cout<<"1 distinct roots, 32 native/compiled comparisons passed\n";
}
