#include "imported_weather.hpp"
#include "local_weather.hpp"
#include "preview_texture.hpp"
#include "signatures.hpp"
#include "struct/graphics/background.hpp"
#include "struct/graphics/surface.hpp"
#include "struct/renderutils.hpp"
#include "struct/rtrect.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iterator>
#include <map>
#include <string>

namespace game
{
namespace imported_weather
{
namespace
{
using namespace local_weather;

struct Layer
{
    const char* texture;
    float x, y;
    float scroll;
    float scaleX = 1.f, scaleY = 1.f;
    uint32_t tint = 0xffffffff;
    eAlignment alignment = ALIGNMENT_DOWN_LEFT;
    bool tile = true, centered = false, additive = false, flipY = false;
    int wave = -1;
    int pulse = -1;
};

const Layer kBedawang[] = {
    {"bg_BN_sky.rttex", 0.f, 1.f, 0.f},
    {"bg_BN_layer3.rttex", 0.f, 1.f, .1f},
    {"bg_BN_layer1.rttex", 0.f, .7f, .175f, .3f, .3f},
    {"bg_BN_layer2.rttex", 0.f, 1.f, .22f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_LEFT, false, true},
    {"bg_BN_layer1.rttex", 0.f, .83f, .35f, .5f, .5f},
    {"bg_BN_layer1.rttex", 0.f, 1.11f, .7f},
};

const Layer kParadise[] = {
    {"bg_pc_sky.rttex", 0.f, 1.f, 0.f},
    {"bg_pc_city.rttex", 0.f, 1.f, .1f},
    {"bg_pc_waves1.rttex", 0.f, 1.f, .1f, 1.f, .85f, 0xffffffff, ALIGNMENT_DOWN_LEFT, true, false, false, false, 0},
    {"bg_pc_waves2.rttex", .1f, 1.f, .1f, 1.f, .85f, 0xffffffff, ALIGNMENT_DOWN_LEFT, true, false, false, false, 1},
    {"bg_pc_waves3.rttex", .2f, 1.f, .1f, 1.f, .85f, 0xffffffff, ALIGNMENT_DOWN_LEFT, true, false, false, false, 2},
    {"bg_pc_island.rttex", -.5f, 1.f, .1f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_LEFT, true, true},
};

constexpr uint32_t kRayCyan = MAKE_RGBA(0, 197, 199, 255);
constexpr uint32_t kRayPink = MAKE_RGBA(233, 33, 179, 255);
constexpr uint32_t kDots = MAKE_RGBA(84, 4, 159, 255);
const Layer kConcert[] = {
    {"bg_cl_sky1.rttex", 0.f, 1.f, 0.f, 1.f, 1.f, MAKE_RGBA(8, 8, 34, 255)},
    {"bg_cl_sky1.rttex", 0.f, 1.f, 0.f, 1.f, 1.f, MAKE_RGBA(20, 29, 77, 255), ALIGNMENT_DOWN_LEFT, true, false, false, true},
    {"bg_cl_dots1.rttex", 0.f, 1.f, .25f, 1.f, 1.f, kDots, ALIGNMENT_DOWN_LEFT, true, false, false, false, -1, 0},
    {"bg_cl_dots2.rttex", 0.f, 1.f, .25f, 1.f, 1.f, kDots, ALIGNMENT_DOWN_LEFT, true, false, false, false, -1, 1},
    {"bg_cl_rays1.rttex", 0.f, 1.f, .45f, 1.f, 1.f, kRayCyan, ALIGNMENT_DOWN_LEFT, true, false, true, false, -1, 2},
    {"bg_cl_rays1.rttex", .5f, 1.f, .45f, 1.f, 1.f, kRayCyan, ALIGNMENT_DOWN_LEFT, true, false, true, false, -1, 2},
    {"bg_cl_rays1.rttex", .25f, .5f, .45f, 1.f, 1.f, kRayCyan, ALIGNMENT_LEFT_CENTER, true, false, true, true, -1, 2},
    {"bg_cl_rays1.rttex", -.25f, .5f, .45f, 1.f, 1.f, kRayCyan, ALIGNMENT_LEFT_CENTER, true, false, true, true, -1, 2},
    {"bg_cl_rays2.rttex", 0.f, 1.f, .45f, 1.f, 1.f, kRayPink, ALIGNMENT_DOWN_LEFT, true, false, true, false, -1, 3},
    {"bg_cl_rays2.rttex", .5f, 1.f, .45f, 1.f, 1.f, kRayPink, ALIGNMENT_DOWN_LEFT, true, false, true, false, -1, 3},
    {"bg_cl_rays2.rttex", .25f, .5f, .45f, 1.f, 1.f, kRayPink, ALIGNMENT_LEFT_CENTER, true, false, true, true, -1, 3},
    {"bg_cl_rays2.rttex", -.25f, .5f, .45f, 1.f, 1.f, kRayPink, ALIGNMENT_LEFT_CENTER, true, false, true, true, -1, 3},
    {"bg_cl_lights.rttex", .5f, 1.f, .45f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_CENTER, false, false, true},
    {"bg_cl_lights.rttex", 1.f, 1.f, .45f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_CENTER, false, false, true},
    {"bg_cl_lights.rttex", .75f, .185f, .45f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_CENTER, false, false, true, true},
    {"bg_cl_lights.rttex", -.75f, .185f, .45f, 1.f, 1.f, 0xffffffff, ALIGNMENT_DOWN_CENTER, false, false, true, true},
};

struct Scene
{
    const Layer* begin;
    const Layer* end;
};

Scene scene(int id)
{
    switch (id)
    {
    case kBedawangNala: return {std::begin(kBedawang), std::end(kBedawang)};
    case kParadiseCity: return {std::begin(kParadise), std::end(kParadise)};
    case kConcertLights: return {std::begin(kConcert), std::end(kConcert)};
    default: return {};
    }
}

float concertOpacity(int pulse, float seconds)
{
    if (pulse < 2)
    {
        const float position = std::fmod(seconds / .4f, 1.f);
        const float transition = std::max(0.f, std::min(1.f, (position - .49f) / .01f));
        return .3f * (pulse == 0 ? 1.f - transition : transition);
    }
    static constexpr float rays[][5] = {{0.f, .35f, 1.f, .35f, 0.f}, {1.f, .35f, 0.f, .35f, 1.f}};
    const float position = 4.f * std::fmod(seconds / 2.f, 1.f);
    const int step = std::min(3, static_cast<int>(position));
    const auto& keys = rays[pulse - 2];
    return keys[step] + (position - step) * (keys[step + 1] - keys[step]);
}

class ImportedBackground final : public Background
{
  public:
    ImportedBackground(Scene scene, float worldWidth) : scene_(scene), center_(worldWidth * .5f)
    {
        m_flashAlpha = 0.f;
    }

    bool load()
    {
        for (auto* layer = scene_.begin; layer != scene_.end; ++layer)
        {
            auto& surface = textures_[layer->texture];
            if (surface)
                continue;
            const std::string path = preview_texture::stage(layer->texture, "qol-weather-");
            if (path.empty())
                return false;
            surface.reset(new Surface());
            if (!surface->LoadFile(path, false) || surface->GetWidth() <= 0 || surface->GetHeight() <= 0)
                return false;
        }
        return true;
    }

    void Render(CL_Vec2f& camera, float) override
    {
        const float width = real::GetScreenSizeXf();
        const float height = real::GetScreenSizeYf();
        if (!(width >= 1.f && height >= 1.f) || !std::isfinite(camera.x))
            return;
        using clock = std::chrono::steady_clock;
        const float seconds = std::chrono::duration<float>(clock::now() - start_).count();
        Surface& base = *textures_.at(scene_.begin->texture);
        const float baseScale = std::max(height / base.GetHeight(), width / base.GetWidth());
        const bool concert = scene_.begin == kConcert;
        const float layerScale = height / textures_.at((scene_.begin + (concert ? 2 : 1))->texture)->GetHeight();
        for (auto* layer = scene_.begin; layer != scene_.end; ++layer)
        {
            Surface& surface = *textures_.at(layer->texture);
            const float factor = layer == scene_.begin || (concert && layer == scene_.begin + 1) ? baseScale : layerScale;
            const CL_Vec2f scale(factor * layer->scaleX, factor * layer->scaleY);
            const float stride = surface.GetWidth() * scale.x;
            const float origin = layer->centered ? center_ : 0.f;
            float x = width * (layer->x + (layer->centered ? .5f : 0.f)) -
                (camera.x - origin) * layer->scroll;
            uint32_t tint = layer->tint;
            if (layer->wave >= 0)
            {
                // The source cycles three textures over five seconds.
                const float phase = std::fmod(seconds / 5.f, 1.f);
                const float distance = std::abs(phase - layer->wave / 3.f);
                const float opacity = std::max(0.f, 1.f - 3.f * std::min(distance, 1.f - distance));
                tint = MAKE_RGBA(255, 255, 255, static_cast<unsigned>(255.f * opacity));
            }
            if (layer->pulse >= 0)
                tint = (tint & 0xffffff00u) | static_cast<unsigned>(255.f * concertOpacity(layer->pulse, seconds));
            if (!(tint & 0xff))
                continue;
            surface.SetBlendingMode(layer->additive ? Surface::BLENDING_ADDITIVE : Surface::BLENDING_PREMULTIPLIED_ALPHA);
            auto drawScale = scale;
            if (!layer->tile)
                surface.BlitScaled(x, height * layer->y, drawScale, layer->alignment, tint, 0.f, nullptr, false, layer->flipY);
            else
            {
                x = std::fmod(x, stride);
                if (x > 0.f)
                    x -= stride;
                if (layer->alignment == ALIGNMENT_DOWN_CENTER)
                    x -= stride * .5f;
                for (float at = x; at < width + stride * .5f; at += stride)
                    surface.BlitScaled(at, height * layer->y, drawScale, layer->alignment, tint, 0.f, nullptr, false, layer->flipY);
            }
        }
    }

  private:
    const Scene scene_;
    const float center_;
    const std::chrono::steady_clock::time_point start_ = std::chrono::steady_clock::now();
    std::map<std::string, std::unique_ptr<Surface>> textures_;
};
} // namespace

bool available(int id)
{
    const auto entry = scene(id);
    if (!entry.begin)
        return false;
    for (auto* layer = entry.begin; layer != entry.end; ++layer)
        if (!preview_texture::embedded(layer->texture).bytes)
            return false;
    return true;
}

std::unique_ptr<Background> create(int id, float worldWidth)
{
    if (!available(id))
        return {};
    std::unique_ptr<ImportedBackground> result(new ImportedBackground(scene(id), worldWidth));
    if (!result->load())
        return {};
    return result;
}
}
}
