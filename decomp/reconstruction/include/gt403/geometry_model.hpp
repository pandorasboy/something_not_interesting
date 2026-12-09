#pragma once
#include <array>
#include <cstddef>
#include <cstring>
#include <type_traits>
namespace gt403::geometry {
// Semantic storage only; no native class ABI or padding claim.
template<class T>
inline void copy_component(T& dst,const T& src) {
    static_assert(std::is_trivially_copyable_v<T>);
    std::memmove(&dst,&src,sizeof(T)); // preserve floating-point bits
}
template<class T,std::size_t N>
struct VectorModel {
    std::array<T,N> components{};
    static VectorModel zero() { return {}; }
    template<std::size_t M>
    static VectorModel from_vector(const VectorModel<T,M>& src) {
        VectorModel result;
        for(std::size_t i=0;i<N && i<M;++i)
            copy_component(result.components[i],src.components[i]);
        return result;
    }
    static VectorModel from_components(const std::array<T,N>& src) {
        VectorModel result;
        for(std::size_t i=0;i<N;++i)
            copy_component(result.components[i],src[i]);
        return result;
    }
    VectorModel& copy_from(const VectorModel& src) {
        for(std::size_t i=0;i<N;++i)copy_component(components[i],src.components[i]);
        return *this;
    }
    T* data() { return components.data(); }
    const T* data() const { return components.data(); }
    // Original symbol spelling exposes T* even on the const overload.
    // Mutation through this result requires an underlying non-const object.
    T* native_const_data() const { return const_cast<T*>(components.data()); }
};
template<class T>
struct RectModel {
    T left{}, top{}, right{}, bottom{};
    static RectModel zero() { return {}; }
    static RectModel from_size(const VectorModel<T,2>& size) {
        RectModel result;
        copy_component(result.right,size.components[0]);
        copy_component(result.bottom,size.components[1]);
        return result;
    }
    static RectModel from_edges(const std::array<T,4>& edges) {
        RectModel result;
        copy_component(result.left,edges[0]);copy_component(result.top,edges[1]);
        copy_component(result.right,edges[2]);copy_component(result.bottom,edges[3]);
        return result;
    }
    void set_top_left(const VectorModel<T,2>& v) {
        copy_component(left,v.components[0]);copy_component(top,v.components[1]);
    }
    void set_top_right(const VectorModel<T,2>& v) {
        copy_component(right,v.components[0]);copy_component(top,v.components[1]);
    }
    void set_bottom_left(const VectorModel<T,2>& v) {
        copy_component(left,v.components[0]);copy_component(bottom,v.components[1]);
    }
    void set_bottom_right(const VectorModel<T,2>& v) {
        copy_component(right,v.components[0]);copy_component(bottom,v.components[1]);
    }
};
}
