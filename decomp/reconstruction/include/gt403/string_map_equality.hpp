#pragma once
#include <algorithm>
#include <string>
#include <utility>
#include <vector>
namespace gt403::StringMapEqualityModel {
using Entry=std::pair<std::string,std::string>;
inline bool Equal(const std::vector<Entry>& a,const std::vector<Entry>& b,unsigned op) {
 if(op==0&&a.size()!=b.size())return false;
 if(op==2)return a.size()==1&&b.size()==1&&a.front()==b.front();
 return a.size()<=b.size()&&std::equal(a.begin(),a.end(),b.begin());
}
}
