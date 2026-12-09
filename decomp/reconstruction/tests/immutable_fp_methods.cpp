#include "gt403/pixel_unpack.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>
using namespace gt403::immutable_fp;
using gt403::pixel_unpack::Kind;
using gt403::pixel_unpack::PixelUnpackModel;
constexpr unsigned BASE=0x200000;
using Bytes=std::vector<unsigned char>;
Bytes decode(const std::string& s){
    if(s.size()!=1024&&s.size()!=20480)throw std::runtime_error("fixture byte count");
    Bytes out(s.size()/2);
    auto nibble=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::runtime_error("hex digit");};
    for(unsigned i=0;i<out.size();++i)out[i]=static_cast<unsigned char>(16*nibble(s[2*i])+nibble(s[2*i+1]));
    return out;
}
struct FixtureMemory final:Memory {
    Bytes data;
    std::set<unsigned> reads,writes;
    Word load(Word a,unsigned n) override {
        if(a<BASE||!n||n>8||a-BASE>data.size()-n)throw std::runtime_error("load");
        Word v=0;for(unsigned i=0;i<n;++i){reads.insert(a-BASE+i);v|=Word(data[a-BASE+i])<<(8*i);}return v;
    }
    void store(Word a,unsigned n,Word v) override {
        if(a<BASE||!n||n>8||a-BASE>data.size()-n)throw std::runtime_error("store");
        for(unsigned i=0;i<n;++i){writes.insert(a-BASE+i);data[a-BASE+i]=static_cast<unsigned char>(v>>(8*i));}
    }
};
std::set<unsigned> get_set(std::istream& f) {
    unsigned n=0;if(!(f>>n)||n>10240)throw std::runtime_error("set size");
    std::set<unsigned> r;while(n--){unsigned x;if(!(f>>x)||x>=10240||!r.insert(x).second)throw std::runtime_error("set entry");}return r;
}
int main(int argc,char** argv){
    if(argc!=3)return 1;
    try{
        const std::string group=argv[2];if(group!="math"&&group!="pixel")throw std::runtime_error("group");
        std::ifstream f(argv[1]);std::string tag,initial,final;
        if(!(f>>tag)||tag!="gt403-immutable-methods-v1")throw std::runtime_error("schema");
        f>>std::hex;std::set<std::pair<Word,Word>> seen;
        while(f>>tag&&tag=="case"){
            Word va,seed,self,second,out,a,b,expected;std::uint32_t status,expected_status;
            if(!(f>>va>>seed>>self>>second>>out>>a>>b>>status>>expected_status>>expected)||seed>=32||!seen.emplace(va,seed).second||status&~16U||expected_status&~16U)throw std::runtime_error("case");
            auto reads=get_set(f),writes=get_set(f);
            if(!(f>>initial>>final))throw std::runtime_error("bytes");
            FixtureMemory m;m.data=decode(initial);Word result=0;
            if((va>=0x1763164)!=(group=="pixel"))throw std::runtime_error("wrong group");
            switch(va){
                case 0x9f14c4:result=bits(ImmutableMathModel::from_degrees(value<float>(a),status));break;
                case 0x9f14e0:result=bits(ImmutableMathModel::to_degrees(read<float>(m,self),status));break;
                case 0x9f1508:write(m,self,ImmutableMathModel::from_degrees(value<float>(a),status));break;
                case 0xa55588:result=bits(ImmutableMathModel::UnwindAngle(value<float>(a),status));break;
                case 0xa55e30:result=bits(ImmutableMathModel::GetAngleBetweenTwoAnglesRadians(value<float>(a),value<float>(b),status));break;
                case 0xb83758:ImmutableMathModel::GetWorldRectOfTile(m,out,self,second,status);break;
                case 0xdbc5c8:ImmutableMathModel::FinalizeMovement(m,self,status);break;
                case 0xdbc908:ImmutableMathModel::SetCollisionSize(m,self,value<float>(a),value<float>(b),status);break;
                case 0xe26994:ImmutableMathModel::StartPuke(m,self,second,status);break;
                case 0x106144c:ImmutableMathModel::GetWingOffset(m,out,self,value<float>(a),status);break;
                case 0x1763164:PixelUnpackModel::A8(m,self,second,status);break;
                case 0x17631f0:PixelUnpackModel::R(m,self,second,1,Kind::unorm,status);break;
                case 0x17632dc:PixelUnpackModel::R(m,self,second,1,Kind::snorm,status);break;
                case 0x1763378:PixelUnpackModel::R(m,self,second,2,Kind::unorm,status);break;
                case 0x1763604:PixelUnpackModel::R(m,self,second,2,Kind::snorm,status);break;
                case 0x1763724:PixelUnpackModel::Rg(m,self,second,1,Kind::unorm,status);break;
                case 0x1763778:PixelUnpackModel::Rg(m,self,second,1,Kind::signed_integer,status);break;
                case 0x17637bc:PixelUnpackModel::Rg(m,self,second,1,Kind::unsigned_integer,status);break;
                case 0x176389c:PixelUnpackModel::Rg(m,self,second,1,Kind::snorm,status);break;
                case 0x176399c:PixelUnpackModel::Rg(m,self,second,2,Kind::unorm,status);break;
                case 0x17639ec:PixelUnpackModel::Rg(m,self,second,2,Kind::signed_integer,status);break;
                case 0x1763a2c:PixelUnpackModel::Rg(m,self,second,2,Kind::unsigned_integer,status);break;
                case 0x1763db8:PixelUnpackModel::Rg(m,self,second,2,Kind::snorm,status);break;
                case 0x1763f30:PixelUnpackModel::Rgb(m,self,second,Kind::unorm,status);break;
                case 0x1764078:PixelUnpackModel::Rgb(m,self,second,Kind::snorm,status);break;
                case 0x17643d4:PixelUnpackModel::Rgba(m,self,second,true,Kind::unorm,status);break;
                case 0x176457c:PixelUnpackModel::Rgba(m,self,second,false,Kind::unorm,status);break;
                case 0x17647e8:PixelUnpackModel::Rgba(m,self,second,false,Kind::snorm,status);break;
                case 0x17656b4:PixelUnpackModel::Rgb10A2(m,self,second,status);break;
                case 0x1765a38:PixelUnpackModel::R24(m,self,second,false,status);break;
                case 0x1765b44:PixelUnpackModel::R24(m,self,second,true,status);break;
                default:throw std::runtime_error("address");
            }
            if(status!=expected_status||result!=expected||m.data!=decode(final)||m.reads!=reads||m.writes!=writes){
                std::cerr<<std::hex<<va<<"/"<<seed<<" mismatch result "<<result<<" vs "<<expected<<" status "<<status<<" vs "<<expected_status<<'\n';return 1;
            }
        }
        Word n=0;if(tag!="end"||!(f>>n)||n!=seen.size()||n!=(group=="math"?320:672)||f>>tag)throw std::runtime_error("count");
        std::cout<<std::dec<<n<<" compiled immutable "<<group<<" semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
