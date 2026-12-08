#include "preview_texture.hpp"
#include "signatures.hpp"

#include <cstdio>

namespace game {
namespace preview_texture {
#ifndef OSGT_QOL_BUNDLED_WEATHER
Texture embedded(const char*) { return {}; }
#endif

std::string stage(const char* name, const char* prefix)
{
    const Texture texture = embedded(name);
    if (!texture.bytes)
        return {};
    std::string path = real::GetSavePath();
    if (path.empty())
        return {};
    if (path.back() != '/')
        path += '/';
    path += std::string(prefix) + name;

    // Native file loading retains the encoded texture name for context recovery.
    const auto temporary = path + ".tmp";
    FILE* file = std::fopen(temporary.c_str(), "wb");
    if (!file)
        return {};
    const bool wrote = std::fwrite(texture.bytes, 1, texture.size, file) == texture.size;
    const bool closed = std::fclose(file) == 0;
    if (wrote && closed && std::rename(temporary.c_str(), path.c_str()) == 0)
        return path;
    std::remove(temporary.c_str());
    return {};
}
}
}
