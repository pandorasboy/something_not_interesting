#pragma once
#include <cstdint>
#include <string_view>
#include <stdexcept>
namespace gt403::IdentifierOrderingModel {
inline unsigned char Upper(unsigned char c) noexcept {
 return c>='a'&&c<='z'?static_cast<unsigned char>(c-'a'+'A'):c;
}
inline std::uint32_t Compare(std::string_view a,std::string_view b,unsigned op) {
 const bool fold=op>=2;
 int diff=0;
 for(std::size_t i=0;i<a.size()&&i<b.size();++i){
  auto x=static_cast<unsigned char>(a[i]),y=static_cast<unsigned char>(b[i]);
  if(fold){x=Upper(x);y=Upper(y);}
  diff=static_cast<int>(x)-static_cast<int>(y);
  if(diff)break;
 }
 if(!diff&&a.size()!=b.size()){
  if(fold)diff=a.size()>b.size()?Upper(static_cast<unsigned char>(a[b.size()])):-static_cast<int>(Upper(static_cast<unsigned char>(b[a.size()])));
  else diff=a.size()>b.size()?1:-1;
 }
 switch(op){case 0:return diff==0;case 1:case 2:return diff<0;case 3:return static_cast<std::uint32_t>(diff);default:throw std::invalid_argument("relation");}
}
}
