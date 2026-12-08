#include "game.hpp"
#include "game/struct/graphics/background.hpp"
#include "imported_weather.hpp"
#include "local_weather.hpp"
#include "local_wardrobe.hpp"
#include "struct/world/world.hpp"
#include "signatures.hpp"
#include "struct/world/worldrenderer.hpp"
#include <cstring>
#include <sstream>
#include <strings.h>

REGISTER_GAME_FUNCTION(WorldRendererForceBackground, "_ZN13WorldRenderer15ForceBackgroundE12eWeatherType", void,
                       WorldRenderer*, int);

REGISTER_GAME_FUNCTION(WorldRendererDestroy, "_ZN13WorldRendererD2Ev", void, WorldRenderer*);
REGISTER_GAME_FUNCTION(WorldActiveWeather, "_ZN5World20GetActiveWeatherTypeEv", int, World*);
REGISTER_GAME_FUNCTION(AvatarOnKilled, "_ZN16AvatarRenderData8OnKilledEv", void, void*);
REGISTER_GAME_FUNCTION(AvatarCheckUpdateDead, "_ZN16AvatarRenderData15CheckUpdateDeadEv", void, void*);

REGISTER_GAME_FUNCTION(FindWeatherTile, "_ZN12WorldTileMap20FindNextTileByItemIDE7eItemIDPi", Tile*,
                       WorldTileMap*, int, int*);
REGISTER_GAME_FUNCTION(SetHeatwaveColor, "_ZN15Background_Haze8SetColorEiii", void, Background*, int, int, int);
REGISTER_GAME_FUNCTION(SetupStuffWeather, "_ZN20Background_Pineapple13SetupSpecificEibbf", void, Background*,
                       int, bool, bool, float);
REGISTER_GAME_FUNCTION(SetupBackgroundWeather, "_ZN17Background_Blocks13SetupSpecificEif", void, Background*, int, float);

namespace
{
using namespace game::local_weather;

struct WeatherPreview
{
    WorldRenderer* renderer = nullptr;
    World* world = nullptr;
    Background* original = nullptr;
    Background* replacement = nullptr;
    int originalId = 0;
    int previewId = 0;
};
WeatherPreview preview;
unsigned backgroundRevision=1;
struct WeatherQuery
{
    World* world = nullptr;
    int id = 0;
};
thread_local WeatherQuery weatherQuery;

class ScopedWeatherQuery
{
  public:
    ScopedWeatherQuery(World* world, int id) : previous(weatherQuery)
    {
        if (world)
            weatherQuery = {world, id};
    }
    ~ScopedWeatherQuery() { weatherQuery = previous; }

  private:
    const WeatherQuery previous;
};

bool hasMascotConfiguration(World* world)
{
    // ForceBackground uses the world lock's two mascot coordinates and item 6280.
    const Tile* lock = world->m_pWorldLockTile;
    if (!lock || !lock->m_pTileExtra || !real::FindWeatherTile)
        return false;
    uint32_t position;
    std::memcpy(&position, static_cast<const uint8_t*>(lock->m_pTileExtra) + 0xb4, sizeof(position));
    int index = 0;
    return position != 0 && real::FindWeatherTile(&world->m_tiles, 6280, &index);
}

const ItemInfo* findWeatherItem(const std::string& parameter)
{
    const auto first = parameter.find_first_not_of(" \t");
    if (first == std::string::npos)
        return nullptr;
    const std::string value = parameter.substr(first, parameter.find_last_not_of(" \t") - first + 1);
    const auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    if (value.find_first_not_of("0123456789") == std::string::npos)
    {
        std::istringstream input(value);
        unsigned id;
        return (input >> id) && id != 0 && id < items.size() && items[id].m_itemID == id ? &items[id] : nullptr;
    }
    for (const ItemInfo& item : items)
        if (item.m_itemID && strcasecmp(value.c_str(), item.m_displayName.c_str()) == 0)
            return &item;
    return nullptr;
}


bool restorePreview(WorldRenderer* renderer)
{
    if (!renderer || renderer != preview.renderer)
        return false;

    const auto saved = preview;
    preview = {};
    if (renderer->m_pBackground != saved.replacement)
    {
        delete saved.original;
        return false;
    }

    renderer->m_pBackground = saved.original;
    renderer->m_curWeather = saved.originalId;
    delete saved.replacement;
    return true;
}

void destroyRenderer(WorldRenderer* renderer)
{
    restorePreview(renderer);
    ++backgroundRevision;
    real::WorldRendererDestroy(renderer);
}

int visualWeather(World* world)
{
    return world && world == weatherQuery.world ? weatherQuery.id : real::WorldActiveWeather(world);
}

void runDeathVisual(void* avatar, void (*nativeDeathVisual)(void*))
{
    // Only the native death visual's weather query sees the local preview.
    if (preview.renderer && preview.previewId == kGrowganoth &&
        preview.renderer->m_pWorld == preview.world &&
        preview.renderer->m_pBackground == preview.replacement)
    {
        ScopedWeatherQuery query(preview.world, kGrowganoth);
        nativeDeathVisual(avatar);
        return;
    }
    nativeDeathVisual(avatar);
}

void onAvatarKilled(void* avatar)
{
    game::local_wardrobe::onKilled(avatar, [](void* data) {
        runDeathVisual(data, real::AvatarOnKilled);
    });
}

void updateAvatarDeath(void* avatar)
{
    runDeathVisual(avatar, real::AvatarCheckUpdateDead);
}
}


namespace game
{

WeatherManager& WeatherManager::get()
{
    static WeatherManager instance;
    return instance;
}

void game::WeatherManager::initialize()
{
    auto& game = game::GameHarness::get();

    real::FindWeatherTile = reinterpret_cast<FindWeatherTile_t>(game.resolveSymbol(pattern::FindWeatherTile));
    real::SetHeatwaveColor = reinterpret_cast<SetHeatwaveColor_t>(game.resolveSymbol(pattern::SetHeatwaveColor));
    real::SetupStuffWeather = reinterpret_cast<SetupStuffWeather_t>(game.resolveSymbol(pattern::SetupStuffWeather));
    real::SetupBackgroundWeather =
        reinterpret_cast<SetupBackgroundWeather_t>(game.resolveSymbol(pattern::SetupBackgroundWeather));
    game.hookFunction<WorldRendererForceBackground_t>(game.resolveSymbol(pattern::WorldRendererForceBackground),
                                                      WorldRendererForceBackground,
                                                      &real::WorldRendererForceBackground);
    game.hookFunctionPattern(pattern::WorldRendererDestroy, destroyRenderer, &real::WorldRendererDestroy);
    game.hookFunctionPattern(pattern::WorldActiveWeather, visualWeather, &real::WorldActiveWeather);
    game.hookFunctionPattern(pattern::AvatarOnKilled, onAvatarKilled, &real::AvatarOnKilled);
    game.hookFunctionPattern(pattern::AvatarCheckUpdateDead, updateAvatarDeath, &real::AvatarCheckUpdateDead);

    auto& events = game::EventsAPI::get();
    events.m_sig_loadFromMem.connect(&game::WeatherManager::refreshItemDB);
}

void game::WeatherManager::refreshItemDB()
{
    auto& weatherMgr = game::WeatherManager::get();
    for (auto item : real::GetApp()->GetItemInfoManager()->m_itemInfo)
    {
        // We only care about weathers
        if (item.m_type != 41)
            continue;
        // Registering weather server-side works by setting alt-path to
        // loader/weather/pretty_name.
        if (item.m_extraString.size() > 0)
        {
            if (item.m_extraString.rfind("loader/weather/", 0) == 0)
            {
                std::string prettyName = item.m_extraString.substr(15);
                auto pair = weatherMgr.weathers.find(prettyName);
                if (pair != weatherMgr.weathers.end())
                {
                    // a match, map it
                    pair->second.mappedID = item.m_effectTimeMS;
                }
            }
        }
    }
}

void game::WeatherManager::registerWeather(std::string prettyName, WeatherCallback pCallback, int weatherID)
{
    CustomWeather weather;
    weather.mappedID = weatherID;
    weather.callback = pCallback;

    auto& weatherMgr = game::WeatherManager::get();
    auto ret = weatherMgr.weathers.insert(make_pair(prettyName, weather));
    CustomWeatherEvent* evt = new CustomWeatherEvent;
    evt->m_prettyName = prettyName;
    evt->m_pCustWeather = &ret.first->second;
    (weatherMgr.m_sig_eventSubscribe)(evt);
    delete evt;
}

static_assert(__builtin_offsetof(WorldRenderer, m_pBackground) == 0xe8, "4.03 background pointer offset");
static_assert(__builtin_offsetof(WorldRenderer, m_curWeather) == 0xf0, "4.03 renderer weather offset");
static_assert(__builtin_offsetof(WorldRenderer, m_bWeatherLock) == 0xf4, "4.03 weather lock offset");
static_assert(__builtin_offsetof(Background, m_areaSize) == 0x20, "4.03 background viewport offset");
static_assert(__builtin_offsetof(World, m_tiles) == 0x78, "4.03 world tilemap offset");
static_assert(__builtin_offsetof(World, m_pWorldLockTile) == 0x180, "4.03 world lock offset");
static_assert(__builtin_offsetof(Tile, m_pTileExtra) == 0x28, "4.03 tile extra offset");

const char* WeatherManager::previewWeather(void* nativeRenderer, int id, const std::string& parameter)
{
    auto* renderer = static_cast<WorldRenderer*>(nativeRenderer);
    const auto* choice = local_weather::findPreview(id);
    if (!choice || !renderer || !renderer->m_pWorld || !renderer->m_pBackground || renderer->m_bWeatherLock)
        return "native preview unavailable";
    if (!local_weather::find(id))
    {
        auto replacement = imported_weather::create(id, renderer->m_pWorld->m_tiles.m_sizeX * 32.f);
        if (!replacement)
            return "could not load imported weather textures";
        if (preview.renderer)
            restorePreview(preview.renderer);
        replacement->m_areaSize = CL_Vec2f(real::GetScreenSizeXf(), real::GetScreenSizeYf());
        preview = {renderer, renderer->m_pWorld, renderer->m_pBackground, replacement.release(), renderer->m_curWeather, id};
        renderer->m_pBackground = preview.replacement;
        return nullptr;
    }
    if (id == kMascot && !hasMascotConfiguration(renderer->m_pWorld))
        return "native preview unavailable";

    int red = 0, green = 0, blue = 0, itemId = 0;
    if (id == kHeatwave)
    {
        if (!real::SetHeatwaveColor)
            return "native Heatwave setup unavailable";
        std::istringstream input(parameter);
        char extra;
        if (!(input >> red >> green >> blue) || (input >> extra) ||
            red < 0 || red > 255 || green < 0 || green > 255 || blue < 0 || blue > 255)
            return "enter three RGB values from 0 to 255";
    }
    else if (id == kStuff || id == kBackground)
    {
        if ((id == kStuff && !real::SetupStuffWeather) || (id == kBackground && !real::SetupBackgroundWeather))
            return "native item setup unavailable";
        const ItemInfo* item = findWeatherItem(parameter);
        if (!item || item->m_fileName.empty())
            return "enter an item name or ID with a drawable sprite";
        // Match Background_Blocks::SetupSpecific's native accepted item types.
        constexpr unsigned allowedTypes = (1u << 18) | (1u << 22) | (1u << 23) | (1u << 28);
        if (id == kBackground &&
            (static_cast<unsigned>(item->m_type) > 28 || !(allowedTypes & (1u << item->m_type))))
            return "choose a background item";
        itemId = item->m_itemID;
    }

    const CL_Vec2f viewport(real::GetScreenSizeXf(), real::GetScreenSizeYf());
    if (!std::isfinite(viewport.x) || !std::isfinite(viewport.y) || viewport.x < 1.f || viewport.y < 1.f)
        return "native preview unavailable";

    if (preview.renderer)
        restorePreview(preview.renderer);
    const bool configurable = id == kHeatwave || id == kStuff || id == kBackground;
    if (!configurable && renderer->m_curWeather == id)
        return nullptr;

    // Detach the original before ForceBackground can delete it. The preview is
    // disposable and Reset reinstates the live server background.
    Background* original = renderer->m_pBackground;
    const int originalId = renderer->m_curWeather;
    renderer->m_pBackground = nullptr;
    if (originalId == id)
        renderer->m_curWeather = -1;
    {
        // Night and Warp variants use the world weather as their constructor mode.
        ScopedWeatherQuery query(choice->constructorReadsWeather ? renderer->m_pWorld : nullptr, id);
        real::WorldRendererForceBackground(renderer, id);
    }
    preview = {renderer, renderer->m_pWorld, original, renderer->m_pBackground, originalId, id};
    if (!preview.replacement || renderer->m_curWeather != id)
    {
        restorePreview(renderer);
        return "native preview unavailable";
    }

    // Apply configuration through the game's weather-specific methods.
    if (id == kHeatwave)
        real::SetHeatwaveColor(preview.replacement, red, green, blue);
    else if (id == kStuff)
        real::SetupStuffWeather(preview.replacement, itemId, true, false, 200.f);
    else if (id == kBackground)
        real::SetupBackgroundWeather(preview.replacement, itemId, 1.f);

    // Native parallax loops step by a fraction of the base viewport width.
    // Several backgrounds leave these dimensions zero on direct factory entry.
    const auto& area = preview.replacement->m_areaSize;
    if (!std::isfinite(area.x) || !std::isfinite(area.y) || area.x < 1.f || area.y < 1.f)
        preview.replacement->m_areaSize = viewport;
    return nullptr;
}

bool WeatherManager::resetWeather(void* renderer)
{
    return restorePreview(static_cast<WorldRenderer*>(renderer));
}

unsigned WeatherManager::weatherRevision(void* nativeRenderer, const void* world)
{
    const auto* renderer = static_cast<const WorldRenderer*>(nativeRenderer);
    return renderer && renderer->m_pWorld == world && renderer->m_pBackground &&
        !renderer->m_bWeatherLock ? backgroundRevision : 0;
}

void WeatherManager::WorldRendererForceBackground(WorldRenderer* this_, int WeatherID)
{
    restorePreview(this_);
    ++backgroundRevision;
    auto& weatherMgr = game::WeatherManager::get();
    for (auto pair : weatherMgr.weathers)
    {
        if (WeatherID == pair.second.mappedID)
        {
            WorldRenderer* pRender = this_;
            if (pRender->m_pBackground != 0)
                delete pRender->m_pBackground;
            Background* pNewBG = pair.second.callback();
            pNewBG->Init(true);
            pRender->m_curWeather = WeatherID;
            pRender->m_pBackground = pNewBG;
            return;
        }
    }
    real::WorldRendererForceBackground(this_, WeatherID);
    return;
}

}; // namespace game
