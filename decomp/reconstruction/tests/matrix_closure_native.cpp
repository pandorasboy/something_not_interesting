#include "gt403/matrix_closure.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::MatrixClosureModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-matrix-closure-v1")return 2;
    f>>std::hex;Word va,seed,op,kind,width,n,lanes,copy,na,nb,nr,fpsr;
    std::map<Word,std::set<Word>> seen;std::size_t total=0;
    while(f>>va>>seed>>op>>kind>>width>>n>>lanes>>copy>>na>>nb>>nr){
        if(!va||seed>=32||op>7||kind>2||n<3||n>4||copy>1||na>16||nb>16||nr>16||!seen[va].insert(seed).second)return 2;
        Values a(na),b(nb),want(nr);
        for(auto& x:a)if(!(f>>x))return 2;
        for(auto& x:b)if(!(f>>x))return 2;
        for(auto& x:want)if(!(f>>x))return 2;
        if(!(f>>fpsr)||(fpsr!=0&&fpsr!=16))return 2;
        auto result=transform(op,kind,width,n,lanes,a,b);
        if(result!=want){std::cerr<<"transform mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=32)return 2;
    std::cout<<total<<" independent native/compiled matrix closure cases passed\n";
}
