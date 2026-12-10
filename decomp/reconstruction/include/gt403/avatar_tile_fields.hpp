#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <stdexcept>
#include <vector>
#include <tuple>
#include <algorithm>
namespace gt403::AvatarTileFieldModel {
// These are field-effect models, not binary-compatible object declarations.
using Words=std::array<std::uint32_t,16>;
using Write=std::tuple<std::uint32_t,unsigned,std::uint32_t>;
struct Result {std::uint32_t returned=0;std::vector<Write> writes;};
inline float value(std::uint32_t b) {
    float x;std::memcpy(&x,&b,4);
    if(!(std::isnormal(x)||x==0.0f))throw std::domain_error("ordinary FP required");
    return x;
}
inline std::uint32_t bits(float x) {
    if(!(std::isnormal(x)||x==0.0f))throw std::domain_error("ordinary FP required");
    std::uint32_t b;std::memcpy(&b,&x,4);return b;
}
inline float add(float a,float b){volatile float x=a+b;return value(bits(x));}
inline float half(float a){volatile float x=a*0.5f;return value(bits(x));}
inline void put(Result& r,std::uint32_t at,std::uint32_t v,unsigned width=4){r.writes.emplace_back(at,width,v);}
inline Result reset_punch(const Words& p) {
    Result r;
    const std::array<unsigned,4> half_offsets{11352,11368,11384,11400};
    const std::array<unsigned,4> full_offsets{11360,11376,11392,11408};
    for(unsigned i=0;i<4;++i) {
        put(r,half_offsets[i],bits(add(half(value(p[i])),0.0f)));
        put(r,full_offsets[i],bits(add(value(p[i]),0.0f)));
    }
    return r;
}
inline Result parent_facing(const Words& p) {
    Result r;
    if(!p[5]&&(p[6]==9||p[7]!=0))return r;
    const auto flag=p[4]&1;
    put(r,7294,flag,1);
    const float x=add(value(p[2]),add(flag?14.0f:0.0f,add(value(p[0]),-7.0f)));
    const float y=add(add(value(p[1]),-12.0f),value(p[3]));
    put(r,7668,bits(x));put(r,7672,bits(y));
    if(p[8])put(r,0x100000+73,flag,1);
    return r;
}
inline Result clothing_items(const Words& p) {return {p[0]&&p[1]?0x100000U+540:10404U,{}};}
inline Result shoes_are_of_type(const Words& p) {return {p[4]==(p[0]&&p[1]?p[3]:p[2]),{}};}
inline Result tile_breakable(const Words& p) {return {(p[0]|2U)!=15U,{}};}
inline Result tile_bedrock(const Words& p) {return {p[0]==15U,{}};}
inline Result tile_flippable(const Words& p) {return {((p[2]|(p[6]==p[7]?p[2]:p[3]))&1U)!=0,{}};}
inline Result tile_sign(const Words& p) {return {p[4]&&(p[5]==2||p[5]==14||p[0]==86),{}};}
inline Result race_start(const Words& p) {Result r;put(r,84,p[0]);return r;}
inline Result starfighter_tick(const Words& p) {Result r;put(r,10548,p[0]);put(r,10552,p[0]+p[1]);return r;}
inline Result bumblebot_rewind(const Words& p) {Result r;put(r,10372,p[0]+900U);return r;}
}
