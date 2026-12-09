#include "gt403/avatar_camera_fields.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>
using namespace gt403::avatar_camera;
constexpr unsigned SIZE=1536,BASE=0x200000;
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
    std::vector<unsigned> events;
    Word load(Word a,unsigned n) override {
        if(a<BASE||a-BASE>SIZE-n||n>8||!n)throw std::runtime_error("load");
        Word v=0;for(unsigned i=0;i<n;++i){events.push_back(a-BASE+i);v|=Word(data[a-BASE+i])<<(8*i);}return v;
    }
    void store(Word a,unsigned n,Word v) override {
        if(a<BASE||a-BASE>SIZE-n||n>8||!n)throw std::runtime_error("store");
        for(unsigned i=0;i<n;++i){events.push_back(SIZE+a-BASE+i);data[a-BASE+i]=static_cast<unsigned char>(v>>(8*i));}
    }
};
int main(int argc,char** argv){
    if(argc!=2)return 1;
    try{
        std::ifstream f(argv[1]);std::string tag,initial,final;
        if(!(f>>tag)||tag!="gt403-avatar-camera-v1")throw std::runtime_error("schema");
        f>>std::hex;std::set<std::pair<Word,Word>> seen;
        while(f>>tag&&tag=="case"){
            Word va,seed,self,a,b,c,out,v0,expected,n;
            if(!(f>>va>>seed>>self>>a>>b>>c>>out>>v0>>expected>>n)||seed>=12||!seen.emplace(va,seed).second||n>64)throw std::runtime_error("case");
            std::vector<unsigned> events(n);for(auto& x:events)if(!(f>>x)||x>=2*SIZE)throw std::runtime_error("event");
            if(!(f>>initial>>final))throw std::runtime_error("bytes");
            FixtureMemory m;m.data=decode(initial);Word result=self;
            switch(va){
                case 0xdb69e8:NetAvatarFields::SetTileInfoForNextPacket(m,self,a,b,c);break;
                case 0xdb6c38:NetAvatarFields::SetPacketReceiever(m,self,a);break;
                case 0xdb6c44:NetAvatarFields::SetPacketSender(m,self,a);break;
                case 0xdbab48:NetAvatarFields::SetEmotionWithTime(m,self,a,static_cast<std::uint32_t>(v0));break;
                case 0xdb8198:NetAvatarFields::SetJumpKeyState(m,self,a);break;
                case 0xdbd1f4:result=AvatarDataClothing::GetClothing(m,self,a);break;
                case 0xdbd280:AvatarDataClothing::SetClothing(m,self,a,b);break;
                case 0xd6305c:WorldCameraFields::GetCamWorldPos(m,self,out);break;
                case 0xd63068:WorldCameraFields::SetCameraTargetCentered(m,self,a);break;
                case 0xd632dc:WorldCameraFields::SetScreenPosOffset(m,self,a);break;
                case 0xd635f0:WorldCameraFields::SetCamWorldPos(m,self,a);break;
                default:throw std::runtime_error("address");
            }
            if(result!=expected||m.data!=decode(final)||m.events!=events){std::cerr<<std::hex<<va<<"/"<<seed<<" mismatch\n";return 1;}
        }
        Word n=0;if(tag!="end"||!(f>>n)||n!=seen.size()||n!=132||f>>tag)throw std::runtime_error("count");
        std::cout<<std::dec<<n<<" compiled avatar/camera semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
