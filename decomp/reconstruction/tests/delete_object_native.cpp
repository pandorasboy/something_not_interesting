#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
using W=std::uint64_t;
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;if(!std::getline(f,line)||line!="gt403-delete-object-v1")return 2;
 const std::set<W> roots{0x1513454,0x15134b8,0x15157c8,0x1515a30,0x1518778,0x151aaa4,0x151ab08,0x151c0b8,0x151ccd8,0x151fda0,0x1526440,0x1526c78,0x15412dc,0x15444b8,0x155d368};
 std::map<W,std::set<W>> seen;
 unsigned count=0;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;W root,seed,ptr,dtor,ref,free,source,sourceLine;
  if(!(s>>root>>seed>>ptr>>dtor>>ref>>free>>source>>sourceLine)||!roots.count(root)||seed>=32||!dtor||!ref||!free||!source||sourceLine>0xffffffff||!seen[root].insert(seed).second)return 3;
  // The handle is cleared before a non-null object's destructor and typed free.
  W old=ptr;ptr=0;
  std::vector<W> want{ptr,old?W(3):W(0)};
  if(old){want.insert(want.end(),{0,dtor,old,1,ref,5,source,sourceLine,old,2,free,old});}
  std::vector<W> actual;W x;while(s>>x)actual.push_back(x);
  if(actual!=want){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 4;}
  ++count;
 }
 if(seen.empty())return 5;
 for(const auto& x:seen)if(x.second.size()!=32)return 6;
 std::cout<<seen.size()<<" distinct roots, "<<count<<" native/compiled comparisons passed\n";
}
