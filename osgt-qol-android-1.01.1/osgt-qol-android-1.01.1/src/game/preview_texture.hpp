#pragma once
#include <cstddef>
#include <string>

namespace game {
namespace preview_texture {
struct Texture
{
    const unsigned char* bytes = nullptr;
    std::size_t size = 0;
};

Texture embedded(const char* name);
// Return an absolute, native-loadable path on success.
std::string stage(const char* name, const char* prefix);
}
}
