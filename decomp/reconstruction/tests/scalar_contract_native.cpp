#include "gt403/scalar_contract.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ScalarContractModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-scalar-contract-v1")return 2;
    f>>std::hex;
    std::uint64_t va,seed,kind,width,param,write,count,off,bits,src,before,after,result;
    Arguments args{};
    std::map<std::uint64_t,std::set<std::uint64_t>> seen;
    std::size_t total=0;
    while(f>>va>>seed>>kind>>width>>param>>write>>count){
        if(seed>=8||kind>3||write>1||count>3||!seen[va].insert(seed).second)return 2;
        for(auto& x:args)if(!(f>>x))return 2;
        std::uint64_t read=0;
        for(unsigned i=0;i<count;++i){
            if(!(f>>off>>bits>>src>>before>>after)||off>16384)return 2;
            if(narrow(before,bits)!=before)return 2;
            auto actual=write?field_write(args,src,bits):before;
            if(actual!=after){std::cerr<<"field mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
            if(!write)read=field_read(before,bits);
        }
        if(!(f>>result))return 2;
        std::uint64_t actual=0;
        switch(kind){
        case 0:actual=literal_return(param,width);break;
        case 1:actual=argument_return(args,param,width);break;
        case 2:if(write||count!=1)return 2;actual=read;break;
        case 3:if(write||count)return 2;actual=field_address(args[0],param);break;
        }
        if(actual!=result){std::cerr<<"return mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=8)return 2;
    std::cout<<total<<" independent native/compiled scalar contract cases passed\n";
}
