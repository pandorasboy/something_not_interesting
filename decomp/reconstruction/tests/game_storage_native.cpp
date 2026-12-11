#include "gt403/game_storage.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace gt403::GameStorageModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-game-storage-v1")return 2;
    constexpr std::array<U,5> roots={0xa453b4,0x1124a44,0xde75c4,0x10e3d10,0xdba1e4};
    std::array<U,5> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<3||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        std::vector<U> r;unsigned off=0;
        if(k<=1){
            off=110;if(v.size()!=off+52||v[3]>24||v[4]>24)return 3;
            Words src{},dst{};std::copy_n(v.begin()+14,48,src.begin());std::copy_n(v.begin()+62,48,dst.begin());
            const gt403::RendererStateModel::Input x{{v[5],v[6],v[7]!=0},v[8],v[3],v[10],v[9],v[11],0,1,0,0,0,0,0,v[12],v[13],0};
            auto y=k==0?VectorAssignWithinCapacity(v[4],v[12],v[13],v[9],src,dst):NoodleBowlHatUpdatePreallocated(x,v[4],src,dst);
            r={y.count,y.frame,y.alt,y.cached};r.insert(r.end(),y.words.begin(),y.words.end());
        }else if(k<=3){
            off=12;if(v.size()!=off+2||v[3]>1)return 3;
            std::array<float,8> x{};for(unsigned i=0;i<8;++i)x[i]=from_bits(v[4+i]);
            auto y=k==2?CalulateHandPosUnrotated(v[3]!=0,x):CalulateHandPosV2Unrotated(v[3]!=0,x);r.assign(y.begin(),y.end());
        }else{
            off=15;if(v.size()!=off+9)return 3;std::array<U,9> ids{};std::copy_n(v.begin()+6,9,ids.begin());
            auto y=CheckTransmulationCached(v[3],v[4],v[5]!=0,ids);r.assign(y.begin(),y.end());
        }
        if(std::vector<U>(v.begin()+off,v.end())!=r){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent game-storage models, "<<total<<" native/compiled comparisons\n";
}
