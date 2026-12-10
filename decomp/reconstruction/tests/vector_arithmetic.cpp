#include "gt403/vector_arithmetic.hpp"
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
using gt403::geometry::VectorArithmeticModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

template<class T> std::uint64_t bits(T value) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    U word{};std::memcpy(&word,&value,sizeof(value));return word;
}
int main() {
    using F=VectorArithmeticModel<float>;
    using D=VectorArithmeticModel<double>;
    bool ix=false;
    F::Vec2 fa{1.5f,-2.0f},fb{2.0f,0.5f};
    CHECK(F::dot(fa,fb,ix)==2.0f);
    CHECK(!ix);
    auto fm=F::componentwise_multiply(fa,fb,ix);
    CHECK(fm.x==3.0f&&fm.y==-1.0f);
    auto& fr=F::multiply_assign(fa,fb,ix);
    CHECK(&fr==&fa&&fa.x==3.0f&&fa.y==-1.0f);
    F::Vec2 self{2.0f,-3.0f};
    auto& self_result=F::multiply_assign(self,self,ix);
    CHECK(&self_result==&self&&self.x==4.0f&&self.y==9.0f);

    ix=false;
    D::Vec2 da{0.1,-0.3},db{0.2,0.4};
    const auto dd=D::dot(da,db,ix);
    CHECK(std::isnormal(dd));
    CHECK(ix);
    auto dm=D::componentwise_multiply(da,db,ix);
    CHECK(std::isnormal(dm.x)&&std::isnormal(dm.y));
    auto& dr=D::multiply_assign(da,db,ix);
    CHECK(&dr==&da&&std::isnormal(da.x)&&std::isnormal(da.y));

    ix=false;
    F::Vec2 zeros{-0.0f,0.0f},ones{1.0f,-1.0f};
    auto zm=F::componentwise_multiply(zeros,ones,ix);
    CHECK(bits(zm.x)==0x80000000ULL&&bits(zm.y)==0x80000000ULL);

    bool rejected=false;
    try { (void)D::dot({std::numeric_limits<double>::infinity(),0.0},{1.0,1.0},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    std::cout<<"vector arithmetic semantic unit tests passed\n";
    return 0;
}
