#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
namespace gt403::geometry {
// Logical contiguous matrix values, not the native class definition.
// Layout order follows the original component accesses. Copy operations
// preserve the complete representation, including floating NaN payloads.
template<class T,std::size_t N> struct MatrixModel {
    static_assert(N>=2&&N<=4);
    std::array<T,N*N> cells;
    static void copy(T& d,const T& s) {std::memcpy(&d,&s,sizeof(T));}
    void leave_unchanged() {}
    static MatrixModel zero() {return MatrixModel{};}
    static MatrixModel identity() {
        auto m=zero();
        for(std::size_t i=0;i<N;++i)m.cells[i*N+i]=T(1);
        return m;
    }
    template<std::size_t M> static MatrixModel from_matrix(const MatrixModel<T,M>& src) {
        auto m=identity();
        for(std::size_t a=0;a<N&&a<M;++a)
            for(std::size_t b=0;b<N&&b<M;++b)
                copy(m.cells[a*N+b],src.cells[a*M+b]);
        return m;
    }
    static MatrixModel from_array(const std::array<T,N*N>& src) {
        MatrixModel m;std::memcpy(m.cells.data(),src.data(),sizeof(T)*N*N);return m;
    }
    static MatrixModel from_unsigned_bytes(const std::array<std::uint8_t,N*N>& src) {
        MatrixModel m;
        for(std::size_t i=0;i<N*N;++i)m.cells[i]=static_cast<T>(src[i]);
        return m;
    }
    template<std::size_t M> MatrixModel& assign(const MatrixModel<T,M>& src) {
        *this=from_matrix(src);return *this;
    }
    static MatrixModel transpose(const MatrixModel& src) {
        MatrixModel m;
        for(std::size_t a=0;a<N;++a)for(std::size_t b=0;b<N;++b)
            copy(m.cells[a*N+b],src.cells[b*N+a]);
        return m;
    }
    static MatrixModel scale(const std::array<T,3>& v) {
        static_assert(N==4);auto m=identity();
        for(std::size_t i=0;i<3;++i)copy(m.cells[i*5],v[i]);
        return m;
    }
    static MatrixModel translate(const std::array<T,3>& v) {
        static_assert(N==4);auto m=identity();
        for(std::size_t i=0;i<3;++i)copy(m.cells[12+i],v[i]);
        return m;
    }
    T* data(){return cells.data();}
    const T* data() const{return cells.data();}
    T& at_valid_index(std::size_t i){return cells[i];}
    const T& at_valid_index(std::size_t i) const{return cells[i];}
    T origin(std::size_t axis) const {static_assert(N==4);return cells[12+axis];}
    // Integer matrix arithmetic uses the observed W-register modular domain,
    // never C++ signed overflow.
    static MatrixModel combine(const MatrixModel& a,const MatrixModel& b,bool subtract) {
        static_assert(std::is_same<T,std::uint32_t>::value);
        MatrixModel m;
        for(std::size_t i=0;i<N*N;++i)m.cells[i]=subtract?a.cells[i]-b.cells[i]:a.cells[i]+b.cells[i];
        return m;
    }
};
}
