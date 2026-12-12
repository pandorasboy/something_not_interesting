#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::BulkSharedFamiliesModel {
using U=std::uint64_t;
using Bytes=std::array<unsigned,32>;
using String=std::vector<unsigned>;
inline U Load(const Bytes& b,U off,U n){U v=0;for(U i=0;i<n;++i)v|=U(b.at(off+i))<<(8*i);return v;}
inline void Put(Bytes& b,U off,U n,U v){for(U i=0;i<n;++i)b.at(off+i)=unsigned((v>>(8*i))&255);}
inline U GetMakeSharedDeleter(U object,U name_addr,U tag_addr,const String& name,const String& tag){
 if(name.empty()||tag.empty()||name.back()!=0||tag.back()!=0)throw std::invalid_argument("name");
 if(name_addr==tag_addr)return object+16;
 return name.front()!=42&&name==tag?object+16:0;
}
inline void SmartPtrDispose(Bytes& self,Bytes& ref,U ctrl){
 const U old=Load(self,0,8);if(old!=ctrl)throw std::invalid_argument("control");
 Put(self,0,8,0);
 if(old){U count=Load(ref,8,4);if(count<2||count>0x7fffffff)throw std::invalid_argument("nonterminal count");Put(ref,8,4,count-1);}
}
}
