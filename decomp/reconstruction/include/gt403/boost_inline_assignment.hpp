#pragma once
#include <array>
#include <algorithm>
#include <cstdint>
#include <stdexcept>
namespace gt403::BoostInlineAssignmentModel {
using U=std::uint64_t;
using Buffer=std::array<std::uint8_t,32>;
inline U tag(const Buffer& b){U v=0;for(unsigned i=0;i<8;++i)v|=U(b[i])<<(8*i);return v;}
inline void set_tag(Buffer& b,U v){for(unsigned i=0;i<8;++i)b[i]=static_cast<std::uint8_t>(v>>(8*i));}
inline void Move(Buffer& dst,Buffer& src){
    if(&dst==&src)return;
    const auto t=tag(src);
    if((t&&!(t&1))||(tag(dst)&&!(tag(dst)&1)))throw std::invalid_argument("untagged storage");
    if(t){dst=src;set_tag(src,0);}else set_tag(dst,0);
}
inline void Swap(Buffer& a,Buffer& b){
    if(&a==&b)return;
    Buffer tmp{};Move(tmp,a);Move(a,b);Move(b,tmp);
}
inline void Assign(Buffer& dst,const std::array<std::uint8_t,24>& input,U v){
    if(!(v&1))throw std::invalid_argument("inline tag");
    Buffer tmp{};set_tag(tmp,v);std::copy(input.begin(),input.end(),tmp.begin()+8);Swap(tmp,dst);
}
}
