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
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-internal-content-v1")return 2;
 std::set<W> seen;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,base,sent,rep,sel;
  if(!(s>>root>>seed>>base>>sent>>rep>>sel)||root!=0x16ac7bc||seed>=32||sel>1)return 3;
  Bytes b(96);for(auto& x:b){W a;if(!(s>>a)||a>255)return 3;x=static_cast<unsigned char>(a);}
  W data=get(b,16,8);
  if(data==rep+24){W n=get(b,48,4);if(n==0||n>0x7fffffff)return 4;put(b,48,n-1,4);}
  else if(data!=sent+24)return 4;
  put(b,0,base,8);
  Bytes actual;W x;while(s>>x){if(x>255)return 5;actual.push_back(static_cast<unsigned char>(x));}
  if(b!=actual||!seen.insert(seed).second){std::cerr<<"mismatch "<<seed<<"\n";return 6;}
 }
 if(seen.size()!=32)return 7;
 std::cout<<"1 distinct root, 32 native/compiled comparisons passed\n";
}
