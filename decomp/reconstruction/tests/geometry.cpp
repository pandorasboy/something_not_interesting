#include "gt403/geometry_model.hpp"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
using namespace gt403::geometry;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)
int main() {
    auto v=VectorModel<int,2>::from_components({3,-9});
    auto longer=VectorModel<int,4>::from_vector(v);
    CHECK((longer.components==std::array<int,4>{3,-9,0,0}));
    auto shorter=VectorModel<int,2>::from_vector(longer);
    CHECK(shorter.components==v.components);
    CHECK(&longer.copy_from(longer)==&longer);
    CHECK((longer.components==std::array<int,4>{3,-9,0,0}));
    CHECK(longer.data()==longer.components.data());
    const auto& c=longer;
    CHECK(c.native_const_data()==longer.data());
    auto rect=RectModel<int>::from_size(v);
    CHECK(rect.left==0&&rect.top==0&&rect.right==3&&rect.bottom==-9);
    rect.set_top_right(VectorModel<int,2>::from_components({7,8}));
    CHECK(rect.left==0&&rect.top==8&&rect.right==7&&rect.bottom==-9);
    rect.set_bottom_left(VectorModel<int,2>::from_components({1,2}));
    CHECK(rect.left==1&&rect.top==8&&rect.right==7&&rect.bottom==2);
    std::array<float,2> raw{};
    const std::uint32_t bits[]={0x7fc01234U,0x80000000U};
    std::memcpy(raw.data(),bits,sizeof(bits));
    auto f=VectorModel<float,2>::from_components(raw);
    auto extended=VectorModel<float,4>::from_vector(f);
    CHECK(std::memcmp(extended.components.data(),bits,sizeof(bits))==0);
    CHECK(extended.components[2]==0.f&&extended.components[3]==0.f);
}
