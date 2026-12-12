#include "gt403/random_range_int.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::RandomRangeIntModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-random-range-int-v1")return 2;
 std::set<unsigned> seen;std::uint32_t va,seed,kind,lo,hi,response,want;f>>std::hex;
 while(f>>va>>seed>>kind>>lo>>hi>>response>>want){
   if(va!=0xa57440||kind||seed>=32||!seen.insert(seed).second)return 3;
   if(RangeFromRandResponse(lo,hi,response)!=want){std::cerr<<"integer range mismatch "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=32)return 3;
 std::cout<<"1 independent random-range-int model, 32 conditional native/compiled comparisons\n";
}
