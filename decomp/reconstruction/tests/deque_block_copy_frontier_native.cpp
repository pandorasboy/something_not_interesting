#include "gt403/deque_block_copy_frontier.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DequeBlockCopyFrontierModel;
int main(int argc,char** argv){
 if(argc!=3)return 1;
 const U roots=std::stoull(argv[2]);if(!roots||roots>14)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!(f>>magic)||magic!="gt403-deque-block-copy-frontier-v1")return 3;
 f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,back,direct,stride,count,dm,s,n,dest,target;
 while(f>>va){
  if(!(f>>seed>>back>>direct>>stride>>count>>dm>>s>>n>>dest>>target)||seed>=32||back>1||direct>1||!seen[va].insert(seed).second||(stride!=16&&stride!=40&&stride!=48&&stride!=104)||count!=512/stride)return 4;
  std::array<U,2> maps{};std::array<U,14> blocks{};std::array<Iter,4> initial{},expected{};
  for(auto& x:maps)if(!(f>>x))return 5;
  for(auto& x:blocks)if(!(f>>x))return 5;
  for(auto& it:initial)for(auto& x:it)if(!(f>>x))return 5;
  Bytes payload(14*count*stride),want(payload.size());
  for(auto& x:payload)if(!(f>>x)||x>255)return 5;
  for(auto& it:expected)for(auto& x:it)if(!(f>>x))return 5;
  for(auto& x:want)if(!(f>>x)||x>255)return 5;
  U events;if(!(f>>events)||events!=n||n>2*count+1)return 6;
  std::vector<Event> ev(events);
  for(auto& e:ev)for(auto& x:e)if(!(f>>x))return 6;
  try{const auto r=Copy(back,direct,stride,count,dm,s,n,dest,target,maps,blocks,initial,std::move(payload));
   if(r.it!=expected||r.bytes!=want||r.events!=ev){std::cerr<<"deque mismatch "<<va<<" "<<seed<<"\n";return 7;}
  }catch(const std::exception& e){std::cerr<<va<<" "<<seed<<" "<<e.what()<<"\n";return 8;}
 }
 if(!f.eof()||seen.size()!=roots)return 9;
 for(const auto& x:seen)if(x.second.size()!=32)return 10;
 std::cout<<"models="<<roots<<" comparisons="<<32*roots<<"\n";
}
