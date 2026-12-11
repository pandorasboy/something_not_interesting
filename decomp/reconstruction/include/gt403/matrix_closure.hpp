#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace gt403::MatrixClosureModel {
using Word=std::uint64_t;
using Values=std::vector<Word>;
template<class T> Values matrix(unsigned op,unsigned n,const Values& a,const Values& b){
    using Bits=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    auto decode=[](Word raw){Bits v=static_cast<Bits>(raw);T x;std::memcpy(&x,&v,sizeof(x));return x;};
    auto encode=[](T x)->Word{Bits v;std::memcpy(&v,&x,sizeof(x));return v;};
    if((n!=3&&n!=4)||a.size()!=n*n||b.size()!=n*n)throw std::invalid_argument("matrix dimension");
    Values result(n*n);
    if(op==2){
        std::vector<unsigned> p(n);for(unsigned i=0;i<n;++i)p[i]=i;
        T total=0;
        do{
            T product=1;unsigned inv=0;
            for(unsigned i=0;i<n;++i){
                product*=decode(a[i*n+p[i]]);
                for(unsigned j=i+1;j<n;++j)inv+=p[i]>p[j];
            }
            total=inv&1?total-product:total+product;
        }while(std::next_permutation(p.begin(),p.end()));
        return {encode(total)};
    }
    for(unsigned i=0;i<n*n;++i){
        if(op==0||op==6)result[i]=op==6&&i==n*n-1?a.at(13):a[(i%n)*n+i/n];
        else if(op==1||op==7){
            T sum=0;for(unsigned k=0;k<n;++k)sum+=decode(a[k*n+i%n])*decode(b[(i/n)*n+k]);
            result[i]=encode(sum);
        }else if(op==3||op==4)result[i]=encode(op==4&&i%(n+1)==0?T(1):T(0));
        else throw std::invalid_argument("matrix operation");
    }
    return result;
}
template<class T> Values real_normalize(unsigned lanes,const Values& a){
    using Bits=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    auto decode=[](Word raw){Bits v=static_cast<Bits>(raw);T x;std::memcpy(&x,&v,sizeof(x));return x;};
    auto encode=[](T x)->Word{Bits v;std::memcpy(&v,&x,sizeof(x));return v;};
    T sum=0;
    for(unsigned i=0;i<lanes;++i){
        T x=decode(a.at(i));
        if(!std::isfinite(x)||std::abs(x)>2||std::trunc(x*4)!=x*4)throw std::invalid_argument("normalization domain");
        sum+=x*x;
    }
    T length=std::sqrt(sum);Values result=a;
    if(length!=0)for(unsigned i=0;i<lanes;++i)result[i]=encode(decode(a[i])/length);
    return result;
}
inline Values integer_normalize(unsigned width,unsigned lanes,bool sign,const Values& a){
    if(width!=8&&width!=16&&width!=32)throw std::invalid_argument("integer width");
    const Word mask=(Word(1)<<width)-1;
    auto decode=[&](Word v){
        if(v>mask)throw std::invalid_argument("bits");
        auto x=static_cast<std::int64_t>(v);
        if(sign&&(v&(Word(1)<<(width-1))))x-=std::int64_t(1)<<width;
        if(x < -8||x>8)throw std::invalid_argument("integer domain");
        return x;
    };
    std::int64_t sum=0;
    for(unsigned i=0;i<lanes;++i){auto x=decode(a.at(i));sum+=x*x;}
    auto divisor=static_cast<std::int64_t>(std::sqrt(static_cast<double>(sum))+0.5);
    Values result=a;
    if(divisor)for(unsigned i=0;i<lanes;++i)result[i]=static_cast<Word>(decode(a[i])/divisor)&mask;
    return result;
}
inline Values transform(unsigned op,unsigned kind,unsigned width,unsigned n,unsigned lanes,const Values& a,const Values& b){
    if(op==5){
        if(a.size()!=n||!b.empty()||(lanes!=3&&lanes!=4)||lanes>n)throw std::invalid_argument("vector dimension");
        if(kind==0&&width==32)return real_normalize<float>(lanes,a);
        if(kind==0&&width==64)return real_normalize<double>(lanes,a);
        if(kind==1||kind==2)return integer_normalize(width,lanes,kind==2,a);
    }else{
        if(kind==0&&width==32)return matrix<float>(op,n,a,b);
        if(kind==0&&width==64)return matrix<double>(op,n,a,b);
        if(kind==2&&width==32)return matrix<std::uint32_t>(op,n,a,b);
    }
    throw std::invalid_argument("transform type");
}
}
