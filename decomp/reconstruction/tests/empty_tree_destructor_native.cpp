#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
using U=std::uint64_t;
using Bytes=std::array<U,64>;
static U get(const Bytes& b,unsigned o){U x=0;for(unsigned i=0;i<8;++i)x|=b[o+i]<<(i*8);return x;}
static void erase_empty(U root){if(root)throw std::invalid_argument("nonempty subtree");}
static void destroy_empty(const Bytes& b,U obj){if(get(b,24)!=obj+8||get(b,32)!=obj+8||get(b,40))throw std::invalid_argument("empty header");erase_empty(get(b,16));}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-empty-tree-destructor-v1")return 2;
 const std::set<U> wrappers{0xaaa588,0xb51320,0xb51430,0xb828c4,0xbb105c,0xbb11c8,0xcf07d4,0xd666c0,0xdc18c8,0xfe75d4,0xffc978,0x10c57e0},direct{0xaab7b8,0xbeeadc,0xd044e0,0xffdf90};
 std::set<std::pair<U,U>> seen;U v,seed,obj;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>obj)||seed>=32||obj!=0x900100+(seed/2)*8||(!wrappers.count(v)&&!direct.count(v))||!seen.emplace(v,seed).second)return 3;
  Bytes b{},after{};for(auto* p:{&b,&after})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(wrappers.count(v))destroy_empty(b,obj);else erase_empty(0);
  if(b!=after)return 1;
 }
 if(!f.eof()||seen.size()!=16*32)return 3;
 std::cout<<"16 distinct roots, 512 native/compiled comparisons passed\n";
}
