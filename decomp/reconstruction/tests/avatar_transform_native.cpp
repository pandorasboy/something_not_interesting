#include "gt403/avatar_transform.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <array>

static float as_float(std::uint32_t x) {
    float f;
    std::memcpy(&f, &x, sizeof f);
    return f;
}
static std::uint32_t as_word(float x) {
    std::uint32_t w;
    std::memcpy(&w, &x, sizeof w);
    return w;
}
template<std::size_t N> bool read(std::istream& in, std::array<float, N>& a) {
    for (auto& f : a) {
        std::uint32_t w;
        if (!(in >> w)) return false;
        f = as_float(w);
    }
    return true;
}
template<std::size_t N> bool compare(std::istream& in, const std::array<float, N>& a) {
    for (const auto f : a) {
        std::uint32_t w;
        if (!(in >> w) || w != as_word(f)) return false;
    }
    return true;
}
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream in(argv[1]);
    std::string magic;
    if (!(in >> magic) || magic != "gt403-avatar-transform-v1") return 2;
    in >> std::hex;
    std::array<unsigned, 2> count{};
    unsigned va, seed, kind;
    while (in >> va) {
        if (!(in >> seed >> kind) || kind > 1 || seed != count[kind] || seed >= 32) return 3;
        bool ok = false;
        if (kind == 0 && va == 0xfcf7d4) {
            gt403::AvatarTransformModel::Mat3 a{}, b{};
            ok = read(in, a) && read(in, b) && compare(in, gt403::AvatarTransformModel::GetWorldTransform(a, b));
        } else if (kind == 1 && va == 0xfcf848) {
            gt403::AvatarTransformModel::Vec2 a{}, b{};
            ok = read(in, a) && read(in, b) && compare(in, gt403::AvatarTransformModel::GetLocalScale(a, b));
        }
        if (!ok) {
            std::cerr << "mismatch " << std::hex << va << " seed " << seed << '\n';
            return 4;
        }
        ++count[kind];
    }
    if (!in.eof() || count[0] != 32 || count[1] != 32) return 5;
    std::cout << "verified 2 avatar transform models, 64 native/C++ comparisons\n";
}
