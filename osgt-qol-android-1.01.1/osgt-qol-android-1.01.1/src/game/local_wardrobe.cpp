#include "local_wardrobe.hpp"

#include "game.hpp"
#include "signatures.hpp"
#include "struct/components/gamelogic.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <strings.h>

REGISTER_GAME_FUNCTION(WardrobeWorldRenderer, "_Z16GetWorldRendererv", void*);
REGISTER_GAME_FUNCTION(WardrobeParticle, "_ZN14ParticleSystem3AddE13eParticleTypefffffi", void,
                       void*, int, float, float, float, float, float, int);
REGISTER_GAME_FUNCTION(WardrobeLocalPlayer, "_ZN18GameLogicComponent14GetLocalPlayerEv", void*, GameLogicComponent*);
REGISTER_GAME_FUNCTION(WardrobeAvatarRender, "_ZN14AvatarRenderer8OnRenderEP9NetAvatar7CL_Vec2IfE", void,
                       void*, void*, const CL_Vec2f*);
REGISTER_GAME_FUNCTION(WardrobeCalcColors, "_ZN14AvatarRenderer10CalcColorsEj", void, void*, unsigned);
REGISTER_GAME_FUNCTION(WardrobeRenderFace, "_ZN14AvatarRenderer10RenderFaceEffiibi", void,
                       void*, float, float, int, int, bool, int);
REGISTER_GAME_FUNCTION(WardrobeRenderBackpack, "_ZN14AvatarRenderer14RenderBackpackEffijb", void,
                       void*, float, float, int, unsigned, bool);
REGISTER_GAME_FUNCTION(WardrobeShadow, "_ZN9NetAvatar14OnShadowRenderEv", void, void*);
REGISTER_GAME_FUNCTION(WardrobeClothingModified, "_ZN16AvatarRenderData18OnClothingModifiedEP9NetAvatar", void, void*, void*);
REGISTER_GAME_FUNCTION(WardrobeCopyAvatar, "_ZN16AvatarRenderData19UpdateFromNetAvatarEP9NetAvatar", void, void*, void*);
REGISTER_GAME_FUNCTION(WardrobeUpdate, "_ZN16AvatarRenderData8OnUpdateEv", void, void*);
REGISTER_GAME_FUNCTION(WardrobeClothingParticles, "_ZN16AvatarRenderData20AddClothingParticlesEbbbb", void,
                       void*, bool, bool, bool, bool);
REGISTER_GAME_FUNCTION(WardrobeJump, "_ZN16AvatarRenderData6OnJumpEv", void, void*);
REGISTER_GAME_FUNCTION(WardrobeRespawn, "_ZN16AvatarRenderData11OnRespawnedEv", void, void*);
REGISTER_GAME_FUNCTION(WardrobeItemIcon, "_Z37SetupEntityIconFromItemUseStaticFrameP8ItemInfoP6Entity7CL_Vec2IfEi13eItemBoxColor",
                       Entity*, ItemInfo*, Entity*, const CL_Vec2f*, int, int);
REGISTER_GAME_FUNCTION(WardrobeTileDestroyed, "_ZN16AvatarRenderData15OnDestroyedTileEP4Tile", void, void*, Tile*);
REGISTER_GAME_FUNCTION(WardrobeDance, "_ZN16AvatarRenderData7OnDanceEv", void, void*);
REGISTER_GAME_FUNCTION(WardrobeTileCreate, "_ZN16AvatarRenderData12OnTileCreateEP4Tilei", void, void*, Tile*, int);
REGISTER_GAME_FUNCTION(WardrobePunch, "_ZN16AvatarRenderData12OnPunchStartEP4Tile", void, void*, Tile*);
REGISTER_GAME_FUNCTION(WardrobePetSetup, "_ZN13PetRenderData18SetupWithoutAvatarEiP16AvatarRenderData", void,
                       void*, int, void*);
REGISTER_GAME_FUNCTION(WardrobePetAttack, "_ZN13PetRenderData6AttackEf", void, void*, float);
REGISTER_GAME_FUNCTION(WardrobePetUpdate, "_ZN13PetRenderData6UpdateEP16AvatarRenderDataf", void, void*, void*, float);

namespace game
{
namespace local_wardrobe
{
namespace
{
constexpr size_t kClothingSlots = 9;
// Android 4.03 slots and fields used by the native visual methods.
constexpr size_t kRendererData = 0x8;
constexpr size_t kRendererSkinTint = 0x28;
constexpr size_t kRendererWingSheet = 0xe0;
constexpr size_t kNetClothing = 0x21c;
constexpr size_t kNetRenderData = 0x2c0;
constexpr size_t kNetVisualFlags = 0x2c2c;
constexpr uint32_t kHasPet = 1u << 31;
constexpr size_t kRenderDataOwner = 0x24f8;
constexpr size_t kRenderWingFrame = 0x2504;
constexpr size_t kRenderPunchMode = 0x1ccc;
constexpr size_t kRenderCharacterFlags = 0x1c3c;
constexpr size_t kRenderClothing = 0x28a4;
constexpr uint32_t kStinky = 0x4000;
constexpr size_t kNetJumpHeld = 0xf8;
constexpr size_t kNetIrradiationVisual = 0x1efe;
constexpr size_t kRenderGliding = 0x1c7c;
constexpr size_t kRenderEmotion = 0x227c;
constexpr size_t kRenderAnimation = 0x1d38;
constexpr size_t kRenderVelocityY = 0x1c54;
constexpr size_t kRenderPosition = 0x1c48;
constexpr size_t kRenderFeetY = 0x1c64;
constexpr size_t kWorldParticles = 0xf8;
constexpr size_t kRenderDelta = 0x1e18;
constexpr size_t kRenderPet = 0x2288;
constexpr size_t kPetItem = 0x50;
constexpr uint16_t kOneRing = 1904;
constexpr uint16_t kNinjaMask = 290;
constexpr uint16_t kBunnyMask = 504;
constexpr uint16_t kParasol = 1020;
constexpr uint16_t kVampireFangs = 1170;
constexpr uint16_t kSabertooth = 1336;
constexpr uint16_t kRingOfForce = 1874;
constexpr uint16_t kDiggerSpade = 2952;
constexpr uint16_t kNoFace = 3774;
constexpr uint16_t kPresentGoblin = 4260;
constexpr uint16_t kHomeEditionGoblin = 4288;
constexpr uint16_t kUraniumNecklace = 4656;
constexpr uint16_t kDaVinciWings = 3308;
constexpr int kAnimatedDaVinciWings = 8286;
constexpr float kDaVinciFlapDuration = 0.4f;
constexpr uint16_t kCursedWizardHat = 590;
constexpr uint16_t kStinkyBucket = 724;
constexpr uint16_t kGreenDragonMask = 1228;
constexpr uint16_t kDemonicHorns = 4208;
constexpr uint16_t kBeekeeperGoggles = 16080;
constexpr uint16_t kNightmareAirRobinsons = 16114;
constexpr int kEyeFlamePunch = 39;
constexpr int kGoblinPunch = 53;
constexpr uint16_t kBrick = 16076;
constexpr uint32_t kVampireSkin = 0xd7f9daff;
constexpr int kNightmareSpark = 0x6b;
constexpr uint32_t kCursedWizardSkin = 0x6ef1f3ff;
constexpr int kDragonPunchMode = 21;
constexpr char kDragon[] = "Dragon of Legend";

using Outfit = std::array<uint16_t, kClothingSlots>;
using NativeClothing = std::array<Outfit, 2>;
struct Wardrobe
{
    const World* world = nullptr;
    void* avatar = nullptr;
    void* preparedData = nullptr;
    Outfit selected{};
    int dragon = 0;
    int punchMode = 0;
    std::array<int, kClothingSlots> punchModes{};
    bool needsRefresh = false;
    bool animatedDaVinci = false;
    int effectOverride = -1;
    float sparkDelay = 0;
    unsigned sparkIndex = 0;
    CL_Vec2f lastSparkPosition{};
    float wingFlapRemaining = 0;
};
Wardrobe wardrobe;
thread_local void* visualOwner = nullptr;
int observedBrickPunch = 0;

void* at(void* object, size_t offset)
{
    return static_cast<uint8_t*>(object) + offset;
}

template<class T> T read(void* object, size_t offset)
{
    T value;
    std::memcpy(&value, at(object, offset), sizeof(value));
    return value;
}

template<class T> void write(void* object, size_t offset, const T& value)
{
    std::memcpy(at(object, offset), &value, sizeof(value));
}

// Legacy punch modes are shared by several items. The original web client
// maps these IDs in clothing_state.cpp. The Android punch switch also
// has dedicated cases for cleats and Demonic Horns.
struct ItemPunch
{
    uint16_t id;
    uint8_t mode;
};
constexpr ItemPunch kItemPunches[] = {
    {138, 0x01}, {366, 0x02}, {472, 0x03}, {594, 0x04}, {768, 0x05}, {900, 0x06},
    {910, 0x07}, {930, 0x08}, {1010, 0x08}, {1016, 0x09}, {1204, 0x0a}, {kGreenDragonMask, 0x06},
    {1250, 0x07}, {1378, 0x0b}, {1440, 0x0c}, {1464, 0x02}, {1484, 0x0d}, {1512, 0x0e},
    {1542, 0x0f}, {1570, 0x12}, {1576, 0x10}, {1648, 0x0e}, {1676, 0x11}, {1710, 0x12},
    {1712, 0x12}, {1714, 0x12}, {1780, 0x14}, {1782, 0x15}, {1804, 0x16}, {1868, 0x17},
    {1874, 0x18}, {1946, 0x19}, {1956, 0x1b}, {1974, 0x1a}, {1980, 0x1e}, {1998, 0x06},
    {2066, 0x1f}, {2182, 0x01}, {2184, 0x01}, {2186, 0x01}, {2188, 0x01}, {2190, 0x01},
    {2192, 0x01}, {2212, 0x20}, {2218, 0x21}, {2220, 0x22}, {2224, 0x0c}, {2266, 0x23},
    {2386, 0x24}, {2388, 0x25}, {2442, 0x01}, {2450, 0x26}, {2476, 0x27}, {2484, 0x07}, {2512, 0x29},
    {2542, 0x01}, {2572, 0x2a}, {2592, 0x2b}, {2636, 0x1d}, {2720, 0x2c}, {2752, 0x2d},
    {2754, 0x2e}, {2756, 0x2f}, {2782, 0x01}, {2800, 0x19}, {2802, 0x31}, {2854, 0x1a},
    {2866, 0x32}, {2876, 0x33}, {2878, 0x34}, {2880, 0x34}, {2886, 0x36}, {2888, 0x35},
    {2890, 0x37}, {2906, 0x35}, {2908, 0x1d}, {2910, 0x38}, {2952, 0x1d}, {2976, 0x01}, {3066, 0x39}, {3070, 0x1d}, {3108, 0x1e},
    {3124, 0x3a}, {3160, 0x1d}, {3162, 0x1d}, {3166, 0x3b}, {3168, 0x3b}, {3214, 0x3c}, {3238, 61}, {3300, 0x40},
    {3418, 0x41}, {3430, 0x06}, {3466, 0x1d}, {3476, 0x42}, {3588, 0x1d}, {3594, 0x12}, {3596, 67},
    {4136, 0x04}, {4150, 0x1f}, {4166, 0x1d}, {4170, 0x35}, {kDemonicHorns, kEyeFlamePunch}, {4252, 0x46}, {4260, kGoblinPunch},
    {4278, 0x35}, {4288, kGoblinPunch}, {4294, 0x0c}, {4464, 0x49}, {4474, 0x48}, {4508, 0x0c},
    {4510, 0x0c}, {4512, 0x0c}, {4514, 0x0c}, {16026, 0x0c}, {16072, 0x1d}, {16080, 0x20},
};
constexpr size_t kPunchSlotOrder[] = {5, 4, 6, 7, 0, 8, 1, 2, 3};
// Android's configured punches dispatch separately for hats, shoes, hands and hair.
constexpr std::array<int, kClothingSlots> kConfiguredPunchBySlot = {{119, 0, 0, 126, 0, 111, 0, 127, 0}};

int punchModeFor(uint16_t item)
{
    if (item == kBrick) return observedBrickPunch;
    const auto* match = std::lower_bound(std::begin(kItemPunches), std::end(kItemPunches), item,
        [](const ItemPunch& effect, uint16_t id) { return effect.id < id; });
    return match != std::end(kItemPunches) && match->id == item ? match->mode : 0;
}

int itemPunchMode(const ItemInfo& item)
{
    const int nativeMode = punchModeFor(item.m_itemID);
    if (nativeMode || item.m_CustomizedPunchInfoStr.empty())
        return nativeMode;
    return kConfiguredPunchBySlot[item.m_bodyPart];
}

int previewPunchMode(const NativeClothing& original, int nativeMode)
{
    if (wardrobe.effectOverride >= 0)
        return wardrobe.effectOverride;
    if (wardrobe.punchMode)
        return wardrobe.punchMode;

    if (nativeMode)
        for (size_t slot : kPunchSlotOrder)
            if (wardrobe.selected[slot] &&
                (punchModeFor(original[0][slot]) == nativeMode || punchModeFor(original[1][slot]) == nativeMode))
                return 0;
    return nativeMode;
}

// The native visual routines call both the regular and transmuted clothing
// getters. Apply both arrays for these calls and restore them before returning
// to simulation, inventory or packet handling.
class VisualClothing
{
  public:
    VisualClothing(void* avatar, void* data, bool applyEffects)
    {
        if (visualOwner == avatar)
            return;
        avatar_ = avatar;
        previous_ = visualOwner;
        visualOwner = avatar;
        original_ = read<NativeClothing>(avatar, kNetClothing);
        auto clothing = original_;
        for (auto& outfit : clothing)
        {
            for (size_t slot = 0; slot < outfit.size(); ++slot)
                if (wardrobe.selected[slot])
                    outfit[slot] = wardrobe.selected[slot];
            // The catalog puts Demonic Horns in Hats, while the native
            // horn animation and violet flame look in Hair.
            const auto hat = wardrobe.selected[0];
            if (hat == kDemonicHorns && !wardrobe.selected[7])
            {
                outfit[0] = 0;
                outfit[7] = hat;
            }
        }
        write(avatar, kNetClothing, clothing);
        if (applyEffects)
        {
            effectData_ = data;
            punchMode_ = read<int>(data, kRenderPunchMode);
            const int mode = previewPunchMode(original_, punchMode_);
            restorePunch_ = mode != punchMode_ || wardrobe.effectOverride >= 0 || wardrobe.punchMode != 0;
            if (restorePunch_)
                write(data, kRenderPunchMode, mode);
            // The Parasol renderer uses the gliding visual byte. Derive it
            // only for the visual callback from an ordinary held jump.
            restoreGliding_ = wardrobe.selected[5] == kParasol &&
                read<uint8_t>(avatar, kNetJumpHeld) && read<float>(data, kRenderVelocityY) >= 0.f;
            if (restoreGliding_)
            {
                gliding_ = read<uint8_t>(data, kRenderGliding);
                write(data, kRenderGliding, uint8_t(1));
            }
        }
    }

    ~VisualClothing()
    {
        if (!avatar_)
            return;
        if (effectData_)
        {
            if (restorePunch_)
                write(effectData_, kRenderPunchMode, punchMode_);
            if (restoreGliding_)
                write(effectData_, kRenderGliding, gliding_);
        }
        write(avatar_, kNetClothing, original_);
        visualOwner = previous_;
    }

  private:
    void* avatar_ = nullptr;
    void* previous_ = nullptr;
    void* effectData_ = nullptr;
    bool restorePunch_ = false;
    bool restoreGliding_ = false;
    uint8_t gliding_ = 0;
    int punchMode_ = 0;
    NativeClothing original_{};
};

bool isDragon(const ItemInfo& item)
{
    return item.m_itemID == 1782 || strcasecmp(item.m_displayName.c_str(), kDragon) == 0 ||
           strcasecmp(item.m_displayName.c_str(), "Legendary Dragon") == 0;
}

bool wearable(const ItemInfo& item)
{
    return item.m_itemID > 0 && item.m_itemID <= UINT16_MAX &&
           item.m_type == 20 && item.m_bodyPart < kClothingSlots && !item.m_displayName.empty();
}

bool ownsPreview(void* avatar)
{
    if (!avatar || avatar != wardrobe.avatar)
        return false;
    auto* logic = real::GetApp()->GetGameLogic();
    if (logic && logic->m_pWorld == wardrobe.world && real::WardrobeLocalPlayer(logic) == avatar)
        return true;
    wardrobe = {};
    return false;
}

void rebuildClothing(void* data, void* avatar)
{
    real::WardrobeClothingModified(data, avatar);
    void* pet = at(data, kRenderPet);
    if (wardrobe.dragon && read<uint16_t>(pet, kPetItem) != wardrobe.dragon)
        real::WardrobePetSetup(pet, wardrobe.dragon, data);
    wardrobe.preparedData = data;
    wardrobe.needsRefresh = false;
}

void prepareClothing(void* data, void* avatar)
{
    if (wardrobe.needsRefresh || wardrobe.preparedData != data)
        rebuildClothing(data, avatar);
}

void clothingModified(void* data, void* avatar)
{
    if (!ownsPreview(avatar) || data != at(avatar, kNetRenderData) ||
        read<void*>(data, kRenderDataOwner) != avatar)
        return real::WardrobeClothingModified(data, avatar);
    VisualClothing clothing(avatar, data, false);
    rebuildClothing(data, avatar);
}

void refreshPunchMode()
{
    wardrobe.punchMode = 0;
    for (size_t slot : kPunchSlotOrder)
    {
        if (!wardrobe.punchModes[slot])
            continue;
        wardrobe.punchMode = wardrobe.punchModes[slot];
        break;
    }
}

void observeBrickPunch(void* data, const Outfit& outfit)
{
    if (observedBrickPunch || outfit[5] != kBrick ||
        std::count_if(outfit.begin(), outfit.end(), [](uint16_t id) { return id != 0; }) != 1)
        return;
    const int mode = read<int>(data, kRenderPunchMode);
    if (mode <= 0 || mode > 248)
        return;
    observedBrickPunch = mode;
    if (wardrobe.selected[5] == kBrick)
    {
        wardrobe.punchModes[5] = mode;
        refreshPunchMode();
    }
}

void copyAvatar(void* data, void* avatar)
{
    if (!avatar || visualOwner || data != at(avatar, kNetRenderData))
        return real::WardrobeCopyAvatar(data, avatar);
    const auto stockOutfit = read<Outfit>(avatar, kNetClothing);
    if (!ownsPreview(avatar))
    {
        real::WardrobeCopyAvatar(data, avatar);
        observeBrickPunch(data, stockOutfit);
        return;
    }
    VisualClothing clothing(avatar, data, false);
    // Copy the current world position before (re)initializing a new pet.
    real::WardrobeCopyAvatar(data, avatar);
    observeBrickPunch(data, stockOutfit);
    prepareClothing(data, avatar);
}

template<class Callback> void withVisualOutfit(void* data, Callback callback)
{
    if (!data || !wardrobe.avatar)
        return callback();
    void* avatar = read<void*>(data, kRenderDataOwner);
    if (!ownsPreview(avatar) || data != at(avatar, kNetRenderData))
        return callback();
    VisualClothing clothing(avatar, data, true);
    prepareClothing(data, avatar);
    callback();
}

bool hasSelected(uint16_t item)
{
    return std::find(wardrobe.selected.begin(), wardrobe.selected.end(), item) != wardrobe.selected.end();
}

void renderAvatar(void* renderer, void* avatar, const CL_Vec2f* scale)
{
    if (!avatar || avatar != wardrobe.avatar)
        return real::WardrobeAvatarRender(renderer, avatar, scale);
    withVisualOutfit(at(avatar, kNetRenderData), [&] {
        if (visualOwner != avatar)
            return real::WardrobeAvatarRender(renderer, avatar, scale);
        const bool uranium = wardrobe.selected[8] == kUraniumNecklace;
        const auto flags = read<uint8_t>(avatar, kNetIrradiationVisual);
        const auto visualFlags = read<uint32_t>(avatar, kNetVisualFlags);
        const auto petItem = read<uint16_t>(at(avatar, kNetRenderData + kRenderPet), kPetItem);
        // OnRender skips the native pet draw when the equipped avatar has no pet.
        const bool showPet = petItem && !(visualFlags & kHasPet) && hasSelected(petItem);
        if (uranium)
            write(avatar, kNetIrradiationVisual, static_cast<uint8_t>(flags | 8));
        if (showPet)
            write(avatar, kNetVisualFlags, visualFlags | kHasPet);
        real::WardrobeAvatarRender(renderer, avatar, scale);
        if (showPet)
            write(avatar, kNetVisualFlags, visualFlags);
        if (uranium)
            write(avatar, kNetIrradiationVisual, flags);
    });
}

bool drawingPreview(void* renderer)
{
    return visualOwner && read<void*>(renderer, kRendererData) == at(visualOwner, kNetRenderData);
}

uint32_t previewSkinColor()
{
    if (wardrobe.selected[0] == kCursedWizardHat) return kCursedWizardSkin;
    if (wardrobe.selected[7] == kNinjaMask) return 0x65656594u;
    if (wardrobe.selected[4] == kBunnyMask) return 0xf0f0f0ffu;
    if (wardrobe.selected[4] == kVampireFangs) return kVampireSkin;
    return 0;
}

void calcColors(void* renderer, unsigned tint)
{
    real::WardrobeCalcColors(renderer, tint);
    if (!drawingPreview(renderer))
        return;
    unsigned skin = read<unsigned>(renderer, kRendererSkinTint);
    // Leave the shadow and aura colors from the explicit native render passes.
    const auto preview = tint ? 0u : previewSkinColor();
    if (preview)
        skin = preview;
    if (wardrobe.selected[5] == kOneRing)
        skin &= 0xffffff00u;
    write(renderer, kRendererSkinTint, skin);
}

void renderFace(void* renderer, float x, float y, int skinColor, int faceColor, bool facingLeft, int variant)
{
    if (!drawingPreview(renderer))
        return real::WardrobeRenderFace(renderer, x, y, skinColor, faceColor, facingLeft, variant);
    if (wardrobe.selected[4] == kNoFace)
        return;
    void* data = read<void*>(renderer, kRendererData);
    if ((wardrobe.selected[0] == kDemonicHorns || wardrobe.selected[7] == kDemonicHorns) &&
        read<uint8_t>(data, kRenderAnimation) == 4)
    {
        // The stock Sabertooth face selection owns the expression frames.
        // Swap this slot only for its draw, with no outfit rebuild.
        const auto clothing = read<NativeClothing>(visualOwner, kNetClothing);
        auto face = clothing;
        face[0][4] = face[1][4] = kSabertooth;
        write(visualOwner, kNetClothing, face);
        real::WardrobeRenderFace(renderer, x, y, skinColor, faceColor, facingLeft, variant);
        write(visualOwner, kNetClothing, clothing);
        return;
    }
    if (wardrobe.selected[0] == kStinkyBucket)
    {
        const auto emotion = read<int>(data, kRenderEmotion);
        write(data, kRenderEmotion, 3);
        real::WardrobeRenderFace(renderer, x, y, skinColor, faceColor, facingLeft, variant);
        write(data, kRenderEmotion, emotion);
        return;
    }
    real::WardrobeRenderFace(renderer, x, y, skinColor, faceColor, facingLeft, variant);
}

void renderBackpack(void* renderer, float x, float y, int item, unsigned color, bool facingLeft)
{
    if (item != kDaVinciWings || !wardrobe.animatedDaVinci || !drawingPreview(renderer) ||
        !read<void*>(renderer, kRendererWingSheet))
        return real::WardrobeRenderBackpack(renderer, x, y, item, color, facingLeft);

    // The native 8286 branch draws both wings from its own animated sheet.
    // Drive the opening and folding frames on a normal jump, entirely in drawing.
    void* data = read<void*>(renderer, kRendererData);
    const float remaining = wardrobe.wingFlapRemaining;
    const float frame = read<float>(data, kRenderWingFrame);
    const float flap = std::min(24.f * (kDaVinciFlapDuration - remaining), 16.f * remaining);
    write(data, kRenderWingFrame, std::max(frame, std::min(flap, 3.9f)));
    real::WardrobeRenderBackpack(renderer, x, y, kAnimatedDaVinciWings, color, facingLeft);
    write(data, kRenderWingFrame, frame);
}

void renderShadow(void* avatar)
{
    if (!avatar || avatar != wardrobe.avatar)
        return real::WardrobeShadow(avatar);
    withVisualOutfit(at(avatar, kNetRenderData), [&] { real::WardrobeShadow(avatar); });
}

void* previewParticles()
{
    void* renderer = real::WardrobeWorldRenderer ? real::WardrobeWorldRenderer() : nullptr;
    return renderer && real::WardrobeParticle ? at(renderer, kWorldParticles) : nullptr;
}

void updateParticles(void* data, float delta)
{
    if (wardrobe.selected[3] != kNightmareAirRobinsons)
        return;
    const auto position = read<CL_Vec2f>(data, kRenderPosition);
    wardrobe.sparkDelay -= delta;
    if (wardrobe.sparkDelay > 0.f)
        return;
    const auto last = wardrobe.lastSparkPosition;
    if (std::abs(last.x - position.x) + std::abs(last.y - position.y) < 2.f)
        return;

    wardrobe.lastSparkPosition = position;
    wardrobe.sparkDelay = 0.28f;
    if (void* particles = previewParticles())
    {
        constexpr float horizontalOffsets[] = {-7.f, 5.f, -2.f, 8.f};
        const float x = position.x + horizontalOffsets[wardrobe.sparkIndex++ % 4];
        const float feet = read<float>(data, kRenderFeetY);
        real::WardrobeParticle(particles, kNightmareSpark, x, feet - 2.f, 0.f, 1.f, 0.f, 0);
    }
}

void updateAvatar(void* data)
{
    withVisualOutfit(data, [&] {
        real::WardrobeUpdate(data);
        if (!visualOwner || visualOwner != read<void*>(data, kRenderDataOwner))
            return;
        const float delta = read<float>(data, kRenderDelta);
        if (!(delta > 0.f && delta <= 0.25f))
            return;
        if (wardrobe.wingFlapRemaining > 0.f)
            wardrobe.wingFlapRemaining = std::max(0.f, wardrobe.wingFlapRemaining - delta);
        updateParticles(data, delta);
        if (read<uint32_t>(visualOwner, kNetVisualFlags) & kHasPet)
            return;
        void* pet = at(data, kRenderPet);
        const auto item = read<uint16_t>(pet, kPetItem);
        if (item && hasSelected(item))
        {
            // An attached local pet still needs the native visual timestep.
            real::WardrobePetUpdate(pet, data, delta);
        }
    });
}

void clothingParticles(void* data, bool a, bool b, bool c, bool d)
{
    if (!visualOwner || visualOwner != read<void*>(data, kRenderDataOwner) ||
        wardrobe.selected[0] != kStinkyBucket)
        return real::WardrobeClothingParticles(data, a, b, c, d);
    const auto flags = read<uint32_t>(data, kRenderCharacterFlags);
    write(data, kRenderCharacterFlags, flags | kStinky);
    real::WardrobeClothingParticles(data, a, b, c, d);
    write(data, kRenderCharacterFlags, flags);
}

void jump(void* data)
{
    withVisualOutfit(data, [&] {
        real::WardrobeJump(data);
        if (wardrobe.animatedDaVinci && visualOwner && visualOwner == read<void*>(data, kRenderDataOwner))
            wardrobe.wingFlapRemaining = kDaVinciFlapDuration;
    });
}

void respawn(void* data)
{
    withVisualOutfit(data, [&] { real::WardrobeRespawn(data); });
}

void punch(void* data, Tile* tile)
{
    if (!tile)
        return real::WardrobePunch(data, tile);
    withVisualOutfit(data, [&] {
        if (!visualOwner || visualOwner != read<void*>(data, kRenderDataOwner))
            return real::WardrobePunch(data, tile);
        if (wardrobe.selected[5] == kBrick && !observedBrickPunch &&
            wardrobe.effectOverride < 0 && real::WardrobePetAttack) {
            void* pet = at(data, kRenderPet);
            if (read<uint16_t>(pet, kPetItem) == kBrick)
                real::WardrobePetAttack(pet, .1f);
        }
        if (wardrobe.selected[4] != kPresentGoblin || read<int>(data, kRenderPunchMode) != kGoblinPunch)
            return real::WardrobePunch(data, tile);

        // The Home Edition projectile reads the cached face slot, not the
        // avatar's clothing arrays. Substitute it for this callback only.
        constexpr size_t face = kRenderClothing + 4 * sizeof(uint16_t);
        const auto originalFace = read<uint16_t>(data, face);
        write(data, face, kHomeEditionGoblin);
        real::WardrobePunch(data, tile);
        write(data, face, originalFace);
    });
}

void dance(void* data)
{
    withVisualOutfit(data, [&] { real::WardrobeDance(data); });
}

void tileDestroyed(void* data, Tile* tile)
{
    withVisualOutfit(data, [&] {
        if (!tile || !visualOwner ||
            visualOwner != read<void*>(data, kRenderDataOwner) || wardrobe.selected[5] != kDiggerSpade)
            return real::WardrobeTileDestroyed(data, tile);
        // GetItemID returns the foreground only. The native burst uses
        // the background art if the destroyed tile has no foreground.
        const int item = tile->m_itemID ? tile->m_itemID : tile->m_itemBGID;
        if (item != 2 && item != 14) // Dirt and Cave Background
            return real::WardrobeTileDestroyed(data, tile);
        // Reuse the native broken-block burst with the original tile art.
        const auto original = read<NativeClothing>(visualOwner, kNetClothing);
        auto outfit = original;
        outfit[0][5] = outfit[1][5] = kRingOfForce;
        write(visualOwner, kNetClothing, outfit);
        real::WardrobeTileDestroyed(data, tile);
        write(visualOwner, kNetClothing, original);
    });
}

void tileCreate(void* data, Tile* tile, int item)
{
    withVisualOutfit(data, [&] { real::WardrobeTileCreate(data, tile, item); });
}

static_assert(__builtin_offsetof(Tile, m_itemID) == 4, "4.03 tile foreground offset");
static_assert(__builtin_offsetof(Tile, m_itemBGID) == 6, "4.03 tile background offset");
static_assert(__builtin_offsetof(ItemInfo, m_bodyPart) == 0x8c, "4.03 clothing slot offset");
}

void initialize()
{
    auto& game = GameHarness::get();
    RESOLVE_SYMBOL(WardrobeWorldRenderer);
    RESOLVE_SYMBOL(WardrobeParticle);
    RESOLVE_SYMBOL(WardrobeItemIcon);
    RESOLVE_SYMBOL(WardrobeLocalPlayer);
    RESOLVE_SYMBOL(WardrobePetSetup);
    RESOLVE_SYMBOL(WardrobePetUpdate);
    RESOLVE_SYMBOL(WardrobePetAttack);
    game.hookFunctionPattern(pattern::WardrobeAvatarRender, renderAvatar, &real::WardrobeAvatarRender);
    game.hookFunctionPattern(pattern::WardrobeCalcColors, calcColors, &real::WardrobeCalcColors);
    game.hookFunctionPattern(pattern::WardrobeRenderFace, renderFace, &real::WardrobeRenderFace);
    game.hookFunctionPattern(pattern::WardrobeRenderBackpack, renderBackpack, &real::WardrobeRenderBackpack);
    game.hookFunctionPattern(pattern::WardrobeShadow, renderShadow, &real::WardrobeShadow);
    game.hookFunctionPattern(pattern::WardrobeClothingModified, clothingModified, &real::WardrobeClothingModified);
    game.hookFunctionPattern(pattern::WardrobeCopyAvatar, copyAvatar, &real::WardrobeCopyAvatar);
    game.hookFunctionPattern(pattern::WardrobeUpdate, updateAvatar, &real::WardrobeUpdate);
    game.hookFunctionPattern(pattern::WardrobeClothingParticles, clothingParticles, &real::WardrobeClothingParticles);
    game.hookFunctionPattern(pattern::WardrobeJump, jump, &real::WardrobeJump);
    game.hookFunctionPattern(pattern::WardrobeRespawn, respawn, &real::WardrobeRespawn);
    game.hookFunctionPattern(pattern::WardrobePunch, punch, &real::WardrobePunch);
    game.hookFunctionPattern(pattern::WardrobeDance, dance, &real::WardrobeDance);
    game.hookFunctionPattern(pattern::WardrobeTileDestroyed, tileDestroyed, &real::WardrobeTileDestroyed);
    game.hookFunctionPattern(pattern::WardrobeTileCreate, tileCreate, &real::WardrobeTileCreate);
}

std::vector<Choice> choices()
{
    const auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    std::vector<Choice> result;
    for (size_t id = 1; id < items.size(); ++id)
    {
        const auto& item = items[id];
        if (item.m_itemID != id || !wearable(item))
            continue;
        std::string label = item.m_displayName;
        for (auto& ch : label)
            if (ch == '|' || ch == '\r' || ch == '\n' || ch == '`')
                ch = ' ';
        result.push_back({static_cast<int>(id), item.m_bodyPart, std::move(label)});
    }
    std::sort(result.begin(), result.end(), [](const Choice& left, const Choice& right) {
        const int order = strcasecmp(left.name.c_str(), right.name.c_str());
        return order == 0 ? left.id < right.id : order < 0;
    });
    return result;
}

Entity* createIcon(Entity* parent, int id)
{
    auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    if (!real::WardrobeItemIcon || id <= 0 || static_cast<size_t>(id) >= items.size() ||
        items[id].m_itemID != static_cast<unsigned>(id) || !wearable(items[id]))
        return nullptr;
    const CL_Vec2f origin{0, 0};
    return real::WardrobeItemIcon(&items[id], parent, &origin, 0, 0);
}

bool selected(int id)
{
    return id > 0 && id <= UINT16_MAX && ownsPreview(wardrobe.avatar) && hasSelected(static_cast<uint16_t>(id));
}

void onKilled(void* data, void (*original)(void*))
{
    withVisualOutfit(data, [&] { original(data); });
}

void reset()
{
    const auto previous = wardrobe;
    wardrobe = {};
    if (previous.effectOverride >= 0 && previous.avatar)
    {
        wardrobe.world = previous.world;
        wardrobe.avatar = previous.avatar;
        wardrobe.effectOverride = previous.effectOverride;
        wardrobe.preparedData = previous.preparedData;
    }
    if (!previous.preparedData)
        return;
    auto* logic = real::GetApp()->GetGameLogic();
    if (logic && logic->m_pWorld == previous.world && real::WardrobeLocalPlayer(logic) == previous.avatar &&
        at(previous.avatar, kNetRenderData) == previous.preparedData)
        real::WardrobeClothingModified(previous.preparedData, previous.avatar);
}

bool selectEffect(int mode)
{
    if (mode < -1 || mode > kLastPreviewEffect || !real::WardrobeLocalPlayer ||
        !real::WardrobePunch || !real::WardrobeUpdate || !real::WardrobeClothingModified)
        return false;
    auto* logic = real::GetApp()->GetGameLogic();
    auto* avatar = logic && logic->m_pWorld ? real::WardrobeLocalPlayer(logic) : nullptr;
    if (!avatar)
        return false;
    if (logic->m_pWorld != wardrobe.world || avatar != wardrobe.avatar)
    {
        wardrobe = {};
        wardrobe.world = logic->m_pWorld;
        wardrobe.avatar = avatar;
        wardrobe.preparedData = at(avatar, kNetRenderData);
    }
    wardrobe.effectOverride = mode;
    if (mode < 0 && wardrobe.selected == Outfit{})
        reset();
    return true;
}

int selectedEffect()
{
    return ownsPreview(wardrobe.avatar) ? wardrobe.effectOverride : -1;
}

void* previewAvatar()
{
    auto* logic = real::GetApp()->GetGameLogic();
    return logic && logic->m_pWorld && real::WardrobeLocalPlayer ? real::WardrobeLocalPlayer(logic) : nullptr;
}

Selection selection()
{
    Selection result{};
    if (ownsPreview(wardrobe.avatar))
        std::copy(wardrobe.selected.begin(), wardrobe.selected.end(), result.begin());
    return result;
}

void restoreSelection(const Selection& saved)
{
    if (!previewAvatar())
        return;
    const auto current = selection();
    const auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    for (size_t slot = 0; slot < saved.size(); ++slot)
    {
        const int id = saved[slot];
        if (id == current[slot])
            continue;
        if (!id && current[slot])
            toggle(current[slot]);
        else if (id > 0 && static_cast<size_t>(id) < items.size() && items[id].m_bodyPart == slot)
            toggle(id);
    }
}

bool toggle(int id)
{
    auto* logic = real::GetApp()->GetGameLogic();
    auto* avatar = (logic && real::WardrobeLocalPlayer) ? real::WardrobeLocalPlayer(logic) : nullptr;
    if (!avatar || !logic->m_pWorld || !real::WardrobeAvatarRender || !real::WardrobeShadow ||
        !real::WardrobeClothingModified || !real::WardrobeCopyAvatar || !real::WardrobeUpdate ||
        !real::WardrobeJump || !real::WardrobeRespawn || !real::WardrobePunch || !real::WardrobeTileCreate ||
        !real::WardrobePetSetup || !real::WardrobePetUpdate)
        return false;

    const auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    if (id <= 0 || static_cast<size_t>(id) >= items.size() ||
        items[id].m_itemID != static_cast<unsigned>(id) || !wearable(items[id]))
        return false;

    if (logic->m_pWorld != wardrobe.world || avatar != wardrobe.avatar)
        wardrobe = {};
    wardrobe.world = logic->m_pWorld;
    wardrobe.avatar = avatar;
    const ItemInfo& item = items[id];
    auto& slot = wardrobe.selected[item.m_bodyPart];
    if (wardrobe.dragon && slot == wardrobe.dragon)
        wardrobe.dragon = 0;
    slot = slot == id ? 0 : static_cast<uint16_t>(id);
    if (item.m_bodyPart == 6)
    {
        wardrobe.animatedDaVinci = slot == kDaVinciWings && items.size() > kAnimatedDaVinciWings;
        wardrobe.wingFlapRemaining = 0.f;
    }
    const bool dragon = slot && isDragon(item);
    if (dragon)
        wardrobe.dragon = slot;
    wardrobe.punchModes[item.m_bodyPart] = slot ? itemPunchMode(item) : 0;
    if (dragon)
        wardrobe.punchModes[item.m_bodyPart] = kDragonPunchMode;
    refreshPunchMode();
    wardrobe.needsRefresh = true;
    if (item.m_bodyPart == 3)
    {
        wardrobe.sparkDelay = 0.f;
        wardrobe.lastSparkPosition = read<CL_Vec2f>(at(avatar, kNetRenderData), kRenderPosition);
    }
    if (wardrobe.selected == Outfit{})
        reset();
    return true;
}
}
}
