#include "gt403/multi_state_dispose.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::MultiStateDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-multi-state-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> counts;U va,seed,kind,n,m;f>>std::hex;
 while(f>>va>>seed>>kind>>n){
   if(kind>2||seed>=64||n<1||n>5||!seen.emplace(va,seed).second)return 3;
   Fields fields(n);for(auto& v:fields)if(!(f>>v))return 3;
   if(!(f>>m)||m<1||m>4)return 3;
   Stores stores(m);for(auto& s:stores)for(auto& v:s)if(!(f>>v))return 3;
   Bytes a{},want{};for(auto* b:{&a,&want})for(auto& v:*b)if(!(f>>v)||v>255)return 3;
   U count;if(!(f>>count)||count>n)return 3;
   Fields expected(count);for(auto& v:expected)if(!(f>>v))return 3;
   Fields got=kind==0?DestroyState(a,fields,stores):kind==1?DisposeEmbedded(a,fields,stores):InlineDispose(a,fields,stores);
   if(a!=want||got!=expected){std::cerr<<"multi state dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
   ++counts[va];
 }
 if(!f.eof()||seen.size()!=29*64||counts.size()!=29)return 3;
 for(auto x:counts)if(x.second!=64)return 3;
 std::cout<<"29 independent multi-state-dispose models, 1856 conditional native/compiled comparisons\n";
}
