#include "gt403/bulk_shared_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::BulkSharedFamiliesModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bulk-shared-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> deleters,smart;U va,seed,kind,base,ctrl,tag_at,name_at,n;f>>std::hex;
 while(f>>va>>seed>>kind>>base>>ctrl>>tag_at>>name_at>>n){
   if(kind>1||seed>=16||!seen.emplace(va,seed).second||n<1||n>128)return 3;
   String tag(n);for(auto& x:tag)if(!(f>>x)||x>255)return 3;
   if(!(f>>n)||n<1||n>128)return 3;
   String name(n);for(auto& x:name)if(!(f>>x)||x>255)return 3;
   Bytes self{},ref{},want{},wr{};
   for(auto& x:self)if(!(f>>x)||x>255)return 3;
   for(auto& x:ref)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& x:wr)if(!(f>>x)||x>255)return 3;
   U out,got=0;if(!(f>>out))return 3;
   if(kind){smart.insert(va);SmartPtrDispose(self,ref,ctrl);}
   else{deleters.insert(va);if(Load(ref,8,8)!=name_at||ctrl)return 3;got=GetMakeSharedDeleter(base,name_at,tag_at,name,tag);}
   if(self!=want||ref!=wr||got!=out){std::cerr<<"bulk shared family mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||deleters.size()!=211||smart.size()!=135||seen.size()!=5536)return 3;
 std::cout<<"346 independent bulk-shared-families models, 5536 conditional native/compiled comparisons\n";
}
