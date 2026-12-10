#include "gt403/tile_queries.hpp"

#include <array>
#include <cfenv>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {
namespace model = gt403::TileQueryModel;

struct Callbacks {
    model::State& tile;
    std::uint32_t now, replacement, capacity;
    unsigned order = 0;
    bool health, foreground;

    unsigned base_app() {
        order = order * 10 + 1;
        return 7;
    }
    unsigned active_system(unsigned app) {
        if (app != 7) throw std::runtime_error("incorrect app argument");
        order = order * 10 + 2;
        return 2;
    }
    std::uint32_t tick(unsigned system) {
        if (system != 2) throw std::runtime_error("incorrect timing system");
        order = order * 10 + 3;
        if (health) tile.damage = static_cast<std::uint8_t>(replacement);
        else if (foreground) tile.effect_end = replacement;
        else tile.background_end = replacement;
        return now;
    }
    unsigned manager() {
        order = order * 10 + 4;
        return 11;
    }
    std::uint32_t hit_capacity(unsigned manager_arg, unsigned item) {
        if (manager_arg != 11 || item != (tile.foreground ? 1u : 2u))
            throw std::runtime_error("incorrect item lookup");
        return capacity;
    }
};

std::array<std::uint32_t, 10> replay(const std::string& operation,
                                     const std::array<std::uint32_t, 10>& input) {
    const auto [end, now, replacement, damage, fg, cap, direction, flags, option, delegated] = input;
    model::State tile{end, end, end, 0x13579bdfu, static_cast<std::uint8_t>(damage),
                      0xa5, static_cast<std::uint16_t>(fg), 2};
    Callbacks calls{tile, now, replacement, cap, 0, operation == "health_percent",
                    operation == "did_effect_just_end"};
    std::uint32_t value = 0;
    unsigned writes = 0;
    if (std::feclearexcept(FE_ALL_EXCEPT) != 0) throw std::runtime_error("FP setup failed");
    if (operation == "did_effect_just_end") {
        value = model::did_effect_just_end(tile, calls);
        if (value) writes = 1;
    } else if (operation == "did_background_effect_just_end") {
        value = model::did_background_effect_just_end(tile, calls);
        if (value) writes = 2;
    } else if (operation == "health_percent") {
        const float health = model::health_percent(tile, calls, calls);
        std::memcpy(&value, &health, sizeof(value));
        if (tile.damage_source == UINT32_MAX) writes = 0x3c;
    } else if (operation == "is_collidable_horiz") {
        float dx;
        std::memcpy(&dx, &direction, sizeof(dx));
        value = model::is_collidable_horiz(end, static_cast<std::uint8_t>(flags), dx,
            0x87654321u, 6u << 20, option != 0,
            [&](std::uint32_t player, std::uintptr_t world, bool enabled) {
                if (player != 0x87654321u || world != (6u << 20) || enabled != (option != 0))
                    throw std::runtime_error("incorrect collision fallback arguments");
                calls.order = calls.order * 10 + 5;
                return delegated != 0;
            });
    } else {
        throw std::runtime_error("unknown tile query");
    }
    const auto exceptions = std::fetestexcept(FE_ALL_EXCEPT);
    if (exceptions & ~FE_INEXACT) throw std::runtime_error("unexpected FP exception");
    return {value, calls.order, writes, exceptions & FE_INEXACT ? 16u : 0u,
            tile.effect_end, tile.background_end, tile.damage_end, tile.damage_source,
            tile.damage, tile.damage_flags};
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2 || std::fesetround(FE_TONEAREST) != 0) return 2;
    std::ifstream fixtures(argv[1]);
    std::string line;
    if (!std::getline(fixtures, line)) return 2;
    unsigned count = 0;
    while (std::getline(fixtures, line)) {
        std::istringstream row(line);
        std::string address, operation, trailing;
        unsigned index;
        std::array<std::uint32_t, 10> input{}, expected{};
        if (!(row >> address >> operation >> index)) return 2;
        for (auto& value : input) if (!(row >> value)) return 2;
        for (auto& value : expected) if (!(row >> value)) return 2;
        if (row >> trailing) return 2;
        if (replay(operation, input) != expected) {
            std::cerr << address << ' ' << operation << " case " << index << " differs\n";
            return 1;
        }
        ++count;
    }
    if (!fixtures.eof() || count != 872) return 2;
    std::cout << count << " direct native/compiled C++ tile query cases passed\n";
}
