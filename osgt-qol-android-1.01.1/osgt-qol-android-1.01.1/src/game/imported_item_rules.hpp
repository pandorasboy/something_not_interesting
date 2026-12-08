#pragma once

#include "game/struct/rtrect.hpp"
#include <cstddef>
#include <cstdint>

namespace game { namespace imported_preview {

enum class Layer { Back, Front, Pet, Behind, InFront, Hat, BackHat, Shoes, Hand, BackHand, Face, Hair, BackHair, Chest, BackChest, Transform };
enum class Motion : uint8_t { Any, Idle, Move, Jump, Fall, Punch };
enum class Blend { Normal, Additive, Premultiplied };

struct Frame
{
    uint8_t x, y;
    unsigned duration;
};

struct Clip
{
    Motion motion;
    bool loop;
    const Frame* frames;
    size_t count;
};

struct SpriteRule
{
    Layer layer;
    const char* texture;
    int width, height;
    uint8_t x, y;
    float offsetX, offsetY, scaleX, scaleY, angle;
    eAlignment leftAlignment, rightAlignment;
    Blend blend;
    bool flipX, flipY, drawShadow, stretchToTarget;
    int facing;
    Motion motion;
    const Clip* clips;
    size_t clipCount;
};

enum class Event { Punch, Jump, Ambient };

struct Burst
{
    Event event;
    const char* texture;
    int width, height, x, y;
    float offsetX, offsetY, velocityX, velocityY, scaleX, scaleY;
    float lifetime, alpha, angle, rotation, interval;
    Blend blend;
    bool beam, flipX, gravity, fade;
};

struct ItemRules
{
    int item;
    const SpriteRule* sprites;
    size_t count;
    const Burst* bursts;
    size_t burstCount;
    const char* punchKey;
};

#ifdef OSGT_QOL_BUNDLED_WEATHER
const ItemRules* itemRules(int id);
#endif

} }
