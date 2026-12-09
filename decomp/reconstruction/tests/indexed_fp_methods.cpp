#include "gt403/indexed_fp_methods.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::indexed_fp;
constexpr unsigned SIZE=512,BASE=0x200000;
using Bytes=std::array<unsigned char,SIZE>;
Bytes decode(const std::string& s){
    if(s.size()!=2*SIZE)throw std::runtime_error("fixture byte count");
    Bytes out{};
    auto nibble=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::runtime_error("hex digit");};
    for(unsigned i=0;i<out.size();++i)out[i]=static_cast<unsigned char>(16*nibble(s[2*i])+nibble(s[2*i+1]));
    return out;
}
struct FixtureMemory final:Memory {
    Bytes data{};
    std::set<unsigned> reads,writes;
    Word load(Word a,unsigned n) override {
        if(a<BASE||a-BASE>SIZE-n||n>8||!n)throw std::runtime_error("load");
        Word v=0;for(unsigned i=0;i<n;++i){reads.insert(a-BASE+i);v|=Word(data[a-BASE+i])<<(8*i);}return v;
    }
    void store(Word a,unsigned n,Word v) override {
        if(a<BASE||a-BASE>SIZE-n||n>8||!n)throw std::runtime_error("store");
        for(unsigned i=0;i<n;++i){writes.insert(a-BASE+i);data[a-BASE+i]=static_cast<unsigned char>(v>>(8*i));}
    }
};
std::set<unsigned> get_set(std::istream& f) {
    unsigned n=0;if(!(f>>n)||n>SIZE)throw std::runtime_error("set size");
    std::set<unsigned> r;while(n--){unsigned x;if(!(f>>x)||x>=SIZE||!r.insert(x).second)throw std::runtime_error("set entry");}return r;
}
int main(int argc,char** argv){
    if(argc!=2)return 1;
    try{
        std::ifstream f(argv[1]);std::string tag,initial,final;
        if(!(f>>tag)||tag!="gt403-indexed-fp-v1")throw std::runtime_error("schema");
        f>>std::hex;std::set<std::pair<Word,Word>> seen;
        while(f>>tag&&tag=="case"){
            Word va,seed,self,second,out,a,b,c;std::uint32_t status,expected;
            if(!(f>>va>>seed>>self>>second>>out>>a>>b>>c>>status>>expected)||seed>=24||!seen.emplace(va,seed).second||status&~16U||expected&~16U)throw std::runtime_error("case");
            auto reads=get_set(f),writes=get_set(f);
            if(!(f>>initial>>final))throw std::runtime_error("bytes");
            FixtureMemory m;m.data=decode(initial);
            switch(va){
                case 0x9f4ea0:MatrixScaleTranslate::scale_self(m,self,value<float>(a),value<float>(b),value<float>(c),status);break;
                case 0x9f4ec0:MatrixScaleTranslate::translate_self(m,self,value<float>(a),value<float>(b),value<float>(c),status);break;
                case 0x9ff0fc:MatrixScaleTranslate::scale_self(m,self,value<double>(a),value<double>(b),value<double>(c),status);break;
                case 0xa0971c:VectorScale::scale<float,3>(m,self,self,value<float>(a),status);break;
                case 0xa0975c:VectorScale::scale<float,3>(m,self,out,value<float>(a),status);break;
                case 0xa0a048:VectorScale::scale<double,3>(m,self,self,value<double>(a),status);break;
                case 0xa0fd04:VectorScale::scale<float,4>(m,self,self,value<float>(a),status);break;
                case 0xa107b4:VectorScale::scale<double,4>(m,self,self,value<double>(a),status);break;
                case 0xa5553c:VectorScale::ScaleRect(m,self,out,value<float>(a),status);break;
                case 0xa563c0:VectorScale::LerpVector(m,self,second,out,value<float>(a),status);break;
                case 0xb2b208:ParticleIndexed::set_size(m,self,value<float>(a),status);break;
                case 0xb2c404:ParticleIndexed::motion_process(m,self,value<float>(a),status);break;
                default:throw std::runtime_error("address");
            }
            if(status!=expected||m.data!=decode(final)||m.reads!=reads||m.writes!=writes){std::cerr<<std::hex<<va<<"/"<<seed<<" mismatch\n";return 1;}
        }
        Word n=0;if(tag!="end"||!(f>>n)||n!=seen.size()||n!=288||f>>tag)throw std::runtime_error("count");
        std::cout<<std::dec<<n<<" compiled indexed FP semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
