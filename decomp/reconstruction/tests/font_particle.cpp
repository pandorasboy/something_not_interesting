#include "gt403/font_particle.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::font_particle;
using Word=std::uint64_t;
struct FixtureMemory final : Memory {
    std::array<unsigned char,128> data{};
    std::set<unsigned> reads,writes;
    std::uint32_t load(unsigned offset,unsigned bytes) override {
        if(offset+bytes>data.size()||bytes>4)throw std::runtime_error("invalid load");
        std::uint32_t v=0;
        for(unsigned j=0;j<bytes;++j){reads.insert(offset+j);v|=std::uint32_t(data[offset+j])<<(8*j);}
        return v;
    }
    void store(unsigned offset,unsigned bytes,std::uint32_t value) override {
        if(offset+bytes>data.size()||bytes>4)throw std::runtime_error("invalid store");
        for(unsigned j=0;j<bytes;++j){writes.insert(offset+j);data[offset+j]=static_cast<unsigned char>(value>>(8*j));}
    }
};
std::set<unsigned> span(std::initializer_list<std::pair<unsigned,unsigned>> fields) {
    std::set<unsigned> s;
    for(const auto& p:fields)for(unsigned j=0;j<p.second;++j)s.insert(p.first+j);
    return s;
}
template<class T> void get(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);std::string tag;
        get(f,tag);if(tag!="gt403-font-particle-v1")throw std::runtime_error("schema");
        f>>std::hex;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            get(f,tag);
            if(tag=="end") {
                Word n=0;get(f,n);
                if(n!=seen.size()||n!=6*162||f>>tag)throw std::runtime_error("count");
                break;
            }
            if(tag!="case")throw std::runtime_error("tag");
            Word va=0,seed=0;
            std::uint32_t a=0,b=0,c=0,status=0,expected_status=0,result=0,expected_result=0;
            get(f,va);get(f,seed);get(f,a);get(f,b);get(f,c);get(f,status);get(f,expected_status);get(f,expected_result);
            if(seed>=162||!seen.emplace(va,seed).second||status&~16U||expected_status&~16U)throw std::runtime_error("case");
            FixtureMemory object;
            std::array<unsigned char,128> final{};
            for(auto* bytes:{&object.data,&final})for(auto& byte:*bytes) {
                unsigned v=0;get(f,v);if(v>255)throw std::runtime_error("invalid byte");byte=static_cast<unsigned char>(v);
            }
            auto reads=span({{44,4}});std::set<unsigned> writes;
            const auto first=float_value(a),second=float_value(b),third=float_value(c);
            switch(va) {
            case 0xa1fc80:reads=span({{18,2}});result=float_bits(RTFontModel::GetLineHeight(object,first,status));break;
            case 0xb2b468:reads=span({{28,4},{44,4}});writes=span({{76,4},{68,1},{72,4},{96,4},{108,4}});ParticleModel::sizing1(object,first,second,status);break;
            case 0xb2b4a0:writes=span({{72,8},{68,1},{96,4},{108,4}});ParticleModel::sizing2(object,first,second,third,status);break;
            case 0xb2b4d0:writes=span({{72,4},{68,1},{96,4},{108,4}});ParticleModel::sizing3(object,first,second,status);break;
            case 0xb2b500:writes=span({{84,4},{80,1},{100,4},{112,4}});ParticleModel::rotating1(object,first,second,status);break;
            case 0xb2b530:reads=span({{32,4},{44,4}});writes=span({{84,4},{80,1},{88,4},{100,4},{112,4}});ParticleModel::rotating2(object,first,second,status);break;
            default:throw std::runtime_error("unknown address");
            }
            if(object.data!=final||object.reads!=reads||object.writes!=writes||status!=expected_status||result!=expected_result) {
                std::cerr<<std::hex<<va<<"/"<<seed<<": native semantic mismatch\n";return 1;
            }
        }
        std::cout<<std::dec<<seen.size()<<" compiled font/particle semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
