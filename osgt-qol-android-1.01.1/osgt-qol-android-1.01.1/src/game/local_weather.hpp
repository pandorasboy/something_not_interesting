#pragma once

namespace game
{
namespace local_weather
{
struct Choice
{
    int id;
    const char* name;
    bool constructorReadsWeather = false;
};

constexpr int kGrowganoth = 9;
constexpr int kMascot = 41;
constexpr int kHeatwave = 28;
constexpr int kStuff = 29;
constexpr int kBackground = 34;

// Native Android 4.03 ForceBackground table. The first 19 choices match the web
// picker. IDs 23, 56, 57 and 62 fall through to the standard Default background.
constexpr Choice kChoices[] = {
    {1, "Beach Blast"},
    {2, "Night", true},
    {3, "Desert"},
    {4, "Default"},
    {5, "City"},
    {6, "Harvest"},
    {7, "Mars Blast"},
    {8, "Spooky"},
    {kGrowganoth, "Growganoth"},
    {10, "Nothingness"},
    {11, "Snow"},
    {12, "Growch"},
    {13, "Growch Happy"},
    {14, "Undersea"},
    {15, "Warp", true},
    {16, "Cosmic", true},
    {17, "Comet", true},
    {18, "Party"},
    {19, "Pineapple"},
    {20, "Night Snow"},
    {21, "Default (alternate)"},
    {22, "Wolf"},
    {24, "Magenta Haze"},
    {25, "Orange Haze"},
    {26, "Green Haze"},
    {27, "Cyan Haze"},
    {kHeatwave, "Heatwave"},
    {kStuff, "Stuff"},
    {30, "Pagoda"},
    {31, "Apocalypse"},
    {32, "Jungle"},
    {33, "Balloon Warz"},
    {kBackground, "Background"},
    {35, "Autumn"},
    {36, "Heart"},
    {37, "St. Patrick's"},
    {38, "Ice Age"},
    {39, "Volcano"},
    {40, "Floating Islands"},
    {kMascot, "Mascot (configured worlds)"},
    {42, "Digital Rain"},
    {43, "Monochrome"},
    {44, "Treasure"},
    {45, "Surgery"},
    {46, "Bountiful"},
    {47, "Night (alternate)", true},
    {48, "Stargazing", true},
    {49, "Ascended"},
    {50, "Destroyed"},
    {51, "Growtopia"},
    {52, "Dungeon"},
    {53, "Legendary City"},
    {54, "Blood Dragon"},
    {55, "Prince of Persia"},
    {58, "Radical City"},
    {59, "Plaza"},
    {60, "Nebula"},
    {61, "Protostar"},
    {63, "Assassin's Creed"},
};

inline const Choice* find(int id)
{
    for (const auto& choice : kChoices)
        if (choice.id == id)
            return &choice;
    return nullptr;
}
} // namespace local_weather
} // namespace game
