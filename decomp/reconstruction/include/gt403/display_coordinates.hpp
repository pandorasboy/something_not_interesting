#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <cfenv>
#include <stdexcept>
#include <vector>
#include <string>
namespace gt403::DisplayCoordinateModel {
using Words=std::array<std::uint32_t,16>;
using Result=std::vector<std::uint32_t>;
inline float value(std::uint32_t b){
    float f;std::memcpy(&f,&b,4);
    if(!(std::isnormal(f)||f==0.0f))throw std::domain_error("ordinary float required");
    return f;
}
inline std::uint32_t bits(float f){
    if(!(std::isnormal(f)||f==0.0f))throw std::domain_error("ordinary float required");
    std::uint32_t b;std::memcpy(&b,&f,4);return b;
}
inline float add(float a,float b){volatile float z=a+b;return value(bits(z));}
inline float sub(float a,float b){volatile float z=a-b;return value(bits(z));}
inline float mul(float a,float b){volatile float z=a*b;return value(bits(z));}
inline float div(float a,float b){if(b==0)throw std::domain_error("zero divisor");volatile float z=a/b;return value(bits(z));}
inline float signed_float(std::uint32_t raw){
    std::int32_t i;std::memcpy(&i,&raw,4);volatile float z=static_cast<float>(i);return value(bits(z));
}
inline float unsigned_float(std::uint32_t raw){volatile float z=static_cast<float>(raw);return value(bits(z));}
inline float integer_roundtrip(float x){
    if(static_cast<double>(x)<-2147483648.0||static_cast<double>(x)>=2147483648.0)throw std::domain_error("conversion range");
    auto truncated=std::trunc(x);
    if(truncated!=x)std::feraiseexcept(FE_INEXACT);
    const auto i=static_cast<std::int32_t>(truncated);
    volatile float z=static_cast<float>(i);return value(bits(z));
}
inline std::uint32_t platform(std::uint32_t emulated){return emulated==0xffffffffU?4U:emulated;}
inline bool desktop(std::uint32_t emulated){return platform(emulated)==4;}
inline float screen_x(const Words& p){return signed_float(p[0]);}
inline float screen_y(const Words& p){return signed_float(p[1]);}
inline Result screen_size(const Words& p){return {bits(screen_x(p)),bits(screen_y(p))};}
inline Result screen_rect(const Words& p){return {0,0,bits(screen_x(p)),bits(screen_y(p))};}
inline float phone_x(float x,float width){return div(integer_roundtrip(mul(width,x)),480.f);}
inline float phone_y(float y,float height){return div(integer_roundtrip(mul(height,y)),320.f);}
inline float pad_x(float x,float width){return mul(integer_roundtrip(mul(width,x)),1.f/1024.f);}
inline float pad_y(float y,float height){return div(integer_roundtrip(mul(height,y)),768.f);}
inline Result pad_pair(const Words& p){return {bits(pad_x(value(p[2]),screen_x(p))),bits(pad_y(value(p[3]),screen_y(p)))};}
inline Result pad_vec(const Words& p){return pad_pair(p);}
inline bool doubled(const Words& p){return p[0]>480U||p[1]>480U;}
inline float phone2_x(float x,const Words& p){return doubled(p)?div(integer_roundtrip(mul(x,960.f)),480.f):x;}
inline float phone2_y(float y,const Words& p){return doubled(p)?div(integer_roundtrip(mul(y,649.f)),320.f):y;}
inline Result phone2_pair(const Words& p){
    const auto x=value(p[2]),y=value(p[3]);
    if(!doubled(p))return {p[2],p[3]};
    return {bits(integer_roundtrip(div(mul(x,960.f),480.f))),bits(integer_roundtrip(div(mul(y,640.f),320.f)))};
}
inline Result phone2_vec(const Words& p){return phone2_pair(p);}
inline float left_offset(const Words& p){return mul(mul(screen_x(p),.05f),unsigned_float(p[5]));}
inline float right_offset(const Words& p){return mul(mul(screen_x(p),-.05f),unsigned_float(p[5]));}
inline float ratio_args(float content,float viewport,bool mode){
    // Native computes the division before selecting a zero result.
    const float ratio=div(add(content,viewport),viewport);
    const float limit=add(viewport,1.f);
    return !mode&&content>limit?0.f:ratio;
}
inline float horizontal_ratio(const Words& p){return ratio_args(sub(value(p[2]),0.f),value(p[3]),p[6]!=0);}
inline float vertical_ratio(const Words& p){return horizontal_ratio(p);}
inline Result scroll_percent(const Words& p){
    const auto dx=sub(value(p[4]),value(p[2])),dy=sub(value(p[5]),value(p[3]));
    return {dx==0?0U:bits(div(value(p[6]),-dx)),dy==0?0U:bits(div(value(p[7]),-dy))};
}
inline Result evaluate(const std::string& op,const Words& p){
    if(op=="platform")return {platform(p[4])};
    if(op=="desktop")return {desktop(p[4])};
    if(op=="screen_x")return {bits(screen_x(p))};
    if(op=="screen_y")return {bits(screen_y(p))};
    if(op=="screen_size")return screen_size(p);
    if(op=="screen_rect")return screen_rect(p);
    if(op=="phone_x")return {bits(phone_x(value(p[2]),screen_x(p)))};
    if(op=="phone_y")return {bits(phone_y(value(p[2]),screen_y(p)))};
    if(op=="pad_x")return {bits(pad_x(value(p[2]),screen_x(p)))};
    if(op=="pad_y")return {bits(pad_y(value(p[2]),screen_y(p)))};
    if(op=="pad_vec")return pad_vec(p);
    if(op=="pad_pair")return pad_pair(p);
    if(op=="phone2_x")return {bits(phone2_x(value(p[2]),p))};
    if(op=="phone2_y")return {bits(phone2_y(value(p[2]),p))};
    if(op=="phone2_vec")return phone2_vec(p);
    if(op=="phone2_pair")return phone2_pair(p);
    if(op=="left_offset")return {bits(left_offset(p))};
    if(op=="right_offset")return {bits(right_offset(p))};
    if(op=="ratio_args")return {bits(ratio_args(value(p[2]),value(p[3]),p[6]!=0))};
    if(op=="horizontal_ratio")return {bits(horizontal_ratio(p))};
    if(op=="vertical_ratio")return {bits(vertical_ratio(p))};
    if(op=="scroll_percent")return scroll_percent(p);
    throw std::invalid_argument("unknown model");
}
}
