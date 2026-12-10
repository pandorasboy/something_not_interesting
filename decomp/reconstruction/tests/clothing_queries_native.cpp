#include "gt403/clothing_queries.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::ifstream fixture(argv[1]);
    std::string line;
    if (!std::getline(fixture, line)) return 2;

    namespace model = gt403::ClothingQueryModel;
    unsigned count = 0;
    while (std::getline(fixture, line)) {
        std::istringstream row(line);
        std::string address, operation, trailing;
        unsigned index, linked, flags;
        model::Items selected{};
        std::uint32_t expected0, expected1;
        if (!(row >> address >> operation >> index >> linked >> flags >>
              selected.hair >> selected.chest >> selected.shoes >> expected0 >> expected1) ||
            row >> trailing || linked > 1 || flags > 255) return 2;
        const model::Items other{
            static_cast<std::uint16_t>(selected.hair == 10048 ? 10049 : 10048),
            static_cast<std::uint16_t>(selected.chest == 3464 ? 3465 : 3464),
            static_cast<std::uint16_t>(selected.shoes == 7384 ? 7385 : 7384),
        };
        const auto& worn = linked ? other : selected;
        const auto* transmutated = linked ? &selected : nullptr;
        std::uint32_t result0, result1 = 0;
        if (operation == "growformer_offset") {
            const auto offset = model::growformer_offset(worn, transmutated,
                                                        static_cast<std::uint8_t>(flags));
            result0 = static_cast<std::uint32_t>(offset[0]);
            result1 = static_cast<std::uint32_t>(offset[1]);
        } else if (operation == "allow_neon_wings") {
            result0 = model::allow_neon_wings(worn, transmutated);
        } else {
            return 2;
        }
        if (result0 != expected0 || result1 != expected1) {
            std::cerr << address << ' ' << operation << " case " << index << " differs\n";
            return 1;
        }
        ++count;
    }
    if (!fixture.eof() || count != 1302) return 2;
    std::cout << count << " direct native/compiled C++ clothing query cases passed\n";
}
