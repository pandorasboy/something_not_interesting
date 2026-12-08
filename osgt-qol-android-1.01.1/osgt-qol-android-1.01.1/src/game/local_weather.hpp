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
constexpr int kConcertLights = 85;
constexpr int kBedawangNala = 87;
constexpr int kParadiseCity = 88;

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

inline const Choice* findPreview(int id)
{
    static constexpr Choice imported[] = {
        {kConcertLights, "Concert Lights"},
        {kBedawangNala, "Bedawang Nala"},
        {kParadiseCity, "Paradise City"},
    };
    if (const auto* native = find(id))
        return native;
    for (const auto& scene : imported)
        if (scene.id == id)
            return &scene;
    return nullptr;
}

// Version 27 weather-machine item IDs are not renderer IDs.
inline int fromMachine(int item)
{
    switch (item) {
        case 932: return 4;    // Sunny
        case 934: return 2;
        case 946: return 3;
        case 984: return 5;
        case 1210: return 8;
        case 1364: return 11;
        case 1490: return 10;
        case 1750: return 15;
        case 2046: return 17;
        case 2284: return 18;
        case 2744: return 19;
        case 3252: return 20;
        case 3446: return 21;  // Spring
        case 3534: return 22;  // Howling Sky
        case 3694: return kHeatwave;
        case 3832: return kStuff;
        case 4242: return 30;
        case 4486: return 31;
        case 4776: return 32;
        case 4892: return 33;
        case 5000: return kBackground;
        case 5112: return 35;
        case 5654: return 36;
        case 5716: return 37;
        case 6854: return 42;
        case 7644: return 38;
        case 8836: return 48;
        case 8896: return 47;  // Meteor Shower
        case 11880: return 59;
        case 12054: return 60;
        case 12056: return 61;
        case 16094: return kConcertLights;
        case 16282: return kBedawangNala;
        case 16406: return kParadiseCity;
        default: return 0;
    }
}
} // namespace local_weather
} // namespace game
