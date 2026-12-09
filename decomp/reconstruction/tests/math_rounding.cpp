#include "gt403/math_rounding.hpp"
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::math_rounding;
float from_bits(std::uint32_t u){float f;std::memcpy(&f,&u,4);return f;}
std::uint32_t bits(float f){std::uint32_t u;std::memcpy(&u,&f,4);return u;}
int main(int argc,char** argv){
    if(argc!=2)return 1;
    try{
        std::ifstream f(argv[1]);std::string tag;
        if(!(f>>tag)||tag!="gt403-math-rounding-v1")throw std::runtime_error("schema");
        f>>std::hex;std::set<std::pair<unsigned,unsigned>> seen;
        while(f>>tag&&tag=="case"){
            unsigned va,seed,a,b,status,result,expected;
            if(!(f>>va>>seed>>a>>b>>status>>result>>expected)||!seen.emplace(va,seed).second||status&~16U||expected&~16U)throw std::runtime_error("fixture");
            float value;
            if(va==0xa55e04&&seed<256)value=ModNearestInt(from_bits(a),from_bits(b),status);
            else if(va==0xa56458&&seed<32)value=GetFract(from_bits(a),status);
            else throw std::runtime_error("address or seed");
            if(bits(value)!=result||status!=expected){std::cerr<<std::hex<<va<<"/"<<seed<<" mismatch\n";return 1;}
        }
        unsigned n=0;if(tag!="end"||!(f>>n)||n!=seen.size()||n!=288||f>>tag)throw std::runtime_error("count");
        std::cout<<std::dec<<n<<" compiled math rounding semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
