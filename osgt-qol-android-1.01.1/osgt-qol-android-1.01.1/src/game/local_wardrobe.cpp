#include "local_wardrobe.hpp"

#include "game.hpp"
#include "imported_preview_catalog.hpp"
#include "imported_item_rules.hpp"
#include "preview_texture.hpp"
#include "signatures.hpp"
#include "struct/components/gamelogic.hpp"
#include "struct/graphics/surface.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <memory>
#include <map>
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
REGISTER_GAME_FUNCTION(WardrobeAvatarDraw, "_ZN14AvatarRenderer6RenderEP16AvatarRenderDataffj7CL_Vec2IfEb", void,
                       void*, void*, float, float, unsigned, const CL_Vec2f*, bool);
REGISTER_GAME_FUNCTION(WardrobeTileSheet, "_ZN16TileSheetManager16GetTileSheetByIDEtb", SurfaceAnim*,
                       void*, uint16_t, bool);
REGISTER_GAME_FUNCTION(WardrobeIconDraw, "_ZN19ItemRenderComponent8OnRenderEP11VariantList", void,
                       EntityComponent*, VariantList*);
REGISTER_GAME_FUNCTION(WardrobePunchInfo, "_ZN15ItemInfoManager22GetCustomizedPunchInfoEi", void*, ItemInfoManager*, int);
REGISTER_GAME_FUNCTION(WardrobePunchInfoConstruct, "_ZN19CustomizedPunchInfoC1Ev", void, void*);
REGISTER_GAME_FUNCTION(WardrobePunchInfoDestroy, "_ZN19CustomizedPunchInfoD2Ev", void, void*);
REGISTER_GAME_FUNCTION(WardrobePunchInfoParse, "_ZN19CustomizedPunchInfo12ParseFromStrERKSs", void, void*, const std::string&);
REGISTER_GAME_FUNCTION(WardrobeSetupFrames, "_ZN11SurfaceAnim15SetupAnimBySizeEii", void, SurfaceAnim*, int, int);
REGISTER_GAME_FUNCTION(WardrobeSetSmoothing, "_ZN7Surface12SetSmoothingEb", void, Surface*, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderBackpack, "_ZN14AvatarRenderer14RenderBackpackEffijb", void,
                       void*, float, float, int, unsigned, bool);
REGISTER_GAME_FUNCTION(WardrobeFrontArm, "_ZN14AvatarRenderer14RenderFrontArmEfffiiibi", void,
                       void*, float, float, float, int, int, int, bool, int);
REGISTER_GAME_FUNCTION(WardrobeBackArm, "_ZN14AvatarRenderer13RenderBackArmEffiiifb", void,
                       void*, float, float, int, int, int, float, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderEyeWear, "_ZN14AvatarRenderer14RenderFaceItemEffiib", void,
                       void*, float, float, int, int, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderHair, "_ZN14AvatarRenderer10RenderHairEffiib", void,
                       void*, float, float, int, int, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderChest, "_ZN14AvatarRenderer15RenderChestItemEffiibbb", void,
                       void*, float, float, int, int, bool, bool, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderHat, "_ZN14AvatarRenderer9RenderHatEffiib", void,
                       void*, float, float, int, int, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderShoes, "_ZN14AvatarRenderer11RenderShoesEffifiibb", void,
                       void*, float, float, int, float, int, int, bool, bool);
REGISTER_GAME_FUNCTION(WardrobeRenderFrontpack, "_ZN14AvatarRenderer15RenderFrontpackEffijb", void,
                       void*, float, float, int, unsigned, bool);
REGISTER_GAME_FUNCTION(WardrobeCameraAnim, "_ZN11WorldCamera20RenderWithCameraAnimEP11SurfaceAnimii7CL_Vec2IfES3_10eAlignmentjfS3_bbi",
                       void, void*, SurfaceAnim*, int, int, const CL_Vec2f*, const CL_Vec2f*,
                       eAlignment, unsigned, float, const CL_Vec2f*, bool, bool, int);
REGISTER_GAME_FUNCTION(WardrobeCamera, "_Z9GetCamerav", void*);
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
REGISTER_GAME_FUNCTION(WardrobePunchUpdate, "_ZN16AvatarRenderData11UpdatePunchEb", void, void*, bool);
REGISTER_GAME_FUNCTION(WardrobePunch, "_ZN16AvatarRenderData12OnPunchStartEP4Tile", void, void*, Tile*);
REGISTER_GAME_FUNCTION(WardrobePetSetup, "_ZN13PetRenderData18SetupWithoutAvatarEiP16AvatarRenderData", void,
                       void*, int, void*);
REGISTER_GAME_FUNCTION(WardrobePetForcePos, "_ZN13PetRenderData8ForcePosE7CL_Vec2IfEb", void,
                       void*, const CL_Vec2f*, bool);
REGISTER_GAME_FUNCTION(WardrobePetConstruct, "_ZN13PetRenderDataC1Ev", void, void*);
REGISTER_GAME_FUNCTION(WardrobePetDestroy, "_ZN13PetRenderDataD2Ev", void, void*);
REGISTER_GAME_FUNCTION(WardrobePetRender, "_ZN11PetRenderer6RenderEP13PetRenderDataP16AvatarRenderDataRK7CL_Vec2IfEbf",
                       void, void*, void*, void*, const CL_Vec2f*, bool, float);
REGISTER_GAME_FUNCTION(WardrobeAvatarPet, "_ZN14AvatarRenderer9RenderPetEbfRK7CL_Vec2IfE", void,
                       void*, bool, float, const CL_Vec2f*);
REGISTER_GAME_FUNCTION(WardrobePetAttack, "_ZN13PetRenderData6AttackEf", void, void*, float);
REGISTER_GAME_FUNCTION(WardrobePetUpdate, "_ZN13PetRenderData6UpdateEP16AvatarRenderDataf", void, void*, void*, float);

namespace game
{
namespace local_wardrobe
{
namespace
{
constexpr size_t kClothingSlots = 9;
constexpr size_t kArtifactSlot = kClothingSlots;
constexpr size_t kNetArtifact = 0x240;
constexpr size_t kRenderArtifact = 0x16e0;
// Android 4.03 slots and fields used by the native visual methods.
constexpr size_t kRendererData = 0x8;
constexpr size_t kRendererPet = 0x10;
constexpr size_t kPetSurface = 0x48;
constexpr size_t kPetHistoryLength = 0x60;
constexpr size_t kRendererSkinTint = 0x28;
constexpr size_t kRendererClothingScale = 0x48;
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
constexpr size_t kRenderVelocity = 0x1c50;
constexpr size_t kRenderOnGround = 0x1c78;
constexpr size_t kRenderFacingLeft = 0x1c7e;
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
// Ordinary 4.03 clothes provide the native geometry for each slot.
constexpr std::array<uint16_t, kClothingSlots> kClothingCarriers = {{46, 36, 48, 40, 34, 92, 350, 44, 1456}};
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
struct LoadedSprite
{
    const imported_preview::SpriteRule* rule;
    std::shared_ptr<SurfaceAnim> sheet;
};

struct LoadedBurst
{
    const imported_preview::Burst* rule;
    std::shared_ptr<SurfaceAnim> sheet;
    float nextEmission = 0.f;
};

struct ActiveBurst
{
    LoadedBurst source;
    CL_Vec2f position, target;
    bool left;
    float elapsed;
};

struct ImportedClothing
{
    const imported_preview::Clothing* info = nullptr;
    std::shared_ptr<SurfaceAnim> sheet;
    std::shared_ptr<void> punch;
    std::vector<LoadedSprite> sprites;
    std::vector<LoadedBurst> bursts;
    std::shared_ptr<SurfaceAnim> petSheet;
    std::shared_ptr<void> nativePet;
    float elapsed = 0.f;
    float motionElapsed = 0.f;
    imported_preview::Motion motion = imported_preview::Motion::Idle;
    CL_Vec2f petPosition{};
    bool petReady = false;
};
using ImportedOutfit = std::array<ImportedClothing, kClothingSlots + 1>;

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
    int standaloneEffect = 0;
    unsigned standaloneSlot = 0;
    std::shared_ptr<void> standaloneScript;
    std::vector<LoadedBurst> standaloneBursts;
    ImportedOutfit imported;
    std::vector<ActiveBurst> bursts;
    float importedAttack = 0.f;
    int transformedItem = 0;
    CL_Vec2f importedTarget{};
    float sparkDelay = 0;
    unsigned sparkIndex = 0;
    CL_Vec2f lastSparkPosition{};
    float wingFlapRemaining = 0;
};
Wardrobe wardrobe;
thread_local void* visualOwner = nullptr;
thread_local bool importedAvatarDrawing = false;
thread_local bool drawingShadow = false;
thread_local bool importedShoesDrawn = false;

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

struct ImportedPunch
{
    uint16_t carrier = 0;
    unsigned slot = 0;
    void* data = nullptr;
    int mode = 0;
};
thread_local ImportedPunch importedPunch;
ItemInfo* clothingCarrier(unsigned slot);

ImportedPunch selectedImportedPunch()
{
    if (wardrobe.effectOverride >= 0)
        return {};
    if (wardrobe.standaloneEffect)
    {
        const auto slot = wardrobe.standaloneSlot;
        if (!wardrobe.standaloneScript)
            return {0, 5, nullptr, kConfiguredPunchBySlot[5]};
        if (const auto* carrier = clothingCarrier(slot))
            return {static_cast<uint16_t>(carrier->m_itemID), slot, wardrobe.standaloneScript.get(),
                    kConfiguredPunchBySlot[slot]};
        return {};
    }
    for (size_t slot : kPunchSlotOrder)
    {
        const auto& entry = wardrobe.imported[slot];
        if (!entry.punch)
            continue;
        if (const auto* carrier = clothingCarrier(slot))
            return {static_cast<uint16_t>(carrier->m_itemID), static_cast<unsigned>(slot), entry.punch.get(), kConfiguredPunchBySlot[slot]};
    }
    return {};
}

void* punchInfo(ItemInfoManager* manager, int id)
{
    if (importedPunch.carrier == id && importedPunch.data)
        return importedPunch.data;
    return real::WardrobePunchInfo(manager, id);
}

const imported_preview::Effect* findImportedPunch(int id)
{
    const auto* end = std::end(imported_preview::kEffects);
    const auto* item = std::lower_bound(std::begin(imported_preview::kEffects), end, id,
        [](const auto& entry, int key) { return entry.id > key; });
    return item != end && item->id == id ? item : nullptr;
}

bool supportsImportedPunch(unsigned slot, const imported_preview::Effect* effect)
{
    return effect && slot < kClothingSlots && kConfiguredPunchBySlot[slot] && real::WardrobePunchInfo &&
           real::WardrobePunchInfoConstruct && real::WardrobePunchInfoParse &&
           real::WardrobePunchInfoDestroy && clothingCarrier(slot);
}

std::shared_ptr<void> loadImportedPunch(unsigned slot, int id)
{
    const auto* effect = findImportedPunch(id);
    if (!supportsImportedPunch(slot, effect))
        return {};
    // 4.03's map stores the 96-byte CustomizedPunchInfo inline. Give
    // the native constructor/parser their own aligned object, independent
    // of the cache it maintains for real item IDs.
    auto storage = std::shared_ptr<void>(new uint64_t[12]{}, [](void* ptr) {
        real::WardrobePunchInfoDestroy(ptr);
        delete[] static_cast<uint64_t*>(ptr);
    });
    real::WardrobePunchInfoConstruct(storage.get());
    real::WardrobePunchInfoParse(storage.get(), std::string(effect->script));
    return storage;
}

int previewPunchMode(const NativeClothing& original, int nativeMode)
{
    if (wardrobe.effectOverride >= 0)
        return wardrobe.effectOverride;
    if (importedPunch.mode)
        return importedPunch.mode;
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
uint32_t previewArtifact()
{
    const auto* entry = wardrobe.imported[kArtifactSlot].info;
    if (!entry)
        return 0;
    const auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    const auto id = static_cast<size_t>(entry->id);
    if (std::strcmp(entry->atlas, "player_artifact.rttex") == 0)
        return id;
    return id < items.size() && items[id].m_itemID == id && items[id].m_type == 107 &&
        items[id].m_displayName == entry->name ? id : 0;
}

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
        previousPunch_ = importedPunch;
        importedPunch = applyEffects ? selectedImportedPunch() : ImportedPunch{};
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
        if (const auto id = previewArtifact())
        {
            savedArtifact_ = read<uint32_t>(avatar, kNetArtifact);
            savedRenderArtifact_ = read<uint32_t>(data, kRenderArtifact);
            artifactData_ = data;
            write(avatar, kNetArtifact, id);
            write(data, kRenderArtifact, id);
        }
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
        if (artifactData_)
        {
            write(avatar_, kNetArtifact, savedArtifact_);
            write(artifactData_, kRenderArtifact, savedRenderArtifact_);
        }
        write(avatar_, kNetClothing, original_);
        importedPunch = previousPunch_;
        visualOwner = previous_;
    }

  private:
    void* avatar_ = nullptr;
    void* previous_ = nullptr;
    void* effectData_ = nullptr;
    void* artifactData_ = nullptr;
    uint32_t savedArtifact_ = 0, savedRenderArtifact_ = 0;
    bool restorePunch_ = false;
    bool restoreGliding_ = false;
    uint8_t gliding_ = 0;
    int punchMode_ = 0;
    NativeClothing original_{};
    ImportedPunch previousPunch_{};
};

// Android reads the cached slot directly for configured punches. Scope the
// carrier to the two native punch callbacks that use it. Rendering still
// sees the equipped clothes and the stock arm pose can follow the script.
class PunchSlot
{
  public:
    explicit PunchSlot(void* data) : data_(data), punch_(importedPunch)
    {
        if (!punch_.mode || !data_)
            return;
        const size_t offset = kRenderClothing + punch_.slot * sizeof(uint16_t);
        previous_ = read<uint16_t>(data_, offset);
        write(data_, offset, punch_.carrier);
    }

    ~PunchSlot()
    {
        if (punch_.mode && data_)
            write(data_, kRenderClothing + punch_.slot * sizeof(uint16_t), previous_);
    }

  private:
    void* data_;
    ImportedPunch punch_;
    uint16_t previous_ = 0;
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

bool hasImportedClothing()
{
    return std::any_of(wardrobe.imported.begin(), wardrobe.imported.end(),
                       [](const ImportedClothing& entry) { return entry.info != nullptr; });
}

ItemInfo* clothingCarrier(unsigned slot)
{
    if (slot == kArtifactSlot)
        slot = 5;
    if (slot >= kClothingCarriers.size())
        return nullptr;
    auto& items = real::GetApp()->GetItemInfoManager()->m_itemInfo;
    const uint16_t id = kClothingCarriers[slot];
    if (id >= items.size())
        return nullptr;
    auto& item = items[id];
    return item.m_itemID == id && wearable(item) && item.m_bodyPart == slot &&
        item.m_visualEffect == 0 ? &item : nullptr;
}

const imported_preview::Clothing* findImportedClothing(int id)
{
    const auto first = std::begin(imported_preview::kClothing);
    const auto last = std::end(imported_preview::kClothing);
    const auto item = std::lower_bound(first, last, id, [](const auto& entry, int key) { return entry.id > key; });
    return item != last && item->id == id ? item : nullptr;
}

std::map<std::string, std::weak_ptr<SurfaceAnim>> importedSheets;
std::map<EntityComponent*, ImportedClothing> importedIcons;

std::shared_ptr<SurfaceAnim> loadImportedSheet(const char* sheetName, bool icon, int frameWidth = 32, int frameHeight = 32)
{
    std::string name = sheetName;
    if (icon)
    {
        const auto iconName = name.substr(0, name.size() - 6) + "_icon.rttex";
        if (preview_texture::embedded(iconName.c_str()).bytes)
            name = iconName;
    }
    const auto key = name + ":" + toString(frameWidth) + ":" + toString(frameHeight);
    auto& cached = importedSheets[key];
    if (auto sheet = cached.lock())
        return sheet;
    const auto path = preview_texture::stage(name.c_str(), "qol-items2-");
    if (path.empty())
        return {};
    auto sheet = std::make_shared<SurfaceAnim>();
    if (!sheet->LoadFile(path, false) || sheet->GetWidth() < frameWidth || sheet->GetHeight() < frameHeight)
        return {};
    real::WardrobeSetupFrames(sheet.get(), frameWidth, frameHeight);
    real::WardrobeSetSmoothing(sheet.get(), false);
    cached = sheet;
    return sheet;
}

bool hasFrame(const imported_preview::Clothing& item, SurfaceAnim& sheet)
{
    const unsigned rows = (item.row + 1) * (item.slot == 3 ? 2 : 1);
    return (item.column + 1) * 32 <= static_cast<unsigned>(sheet.GetWidth()) &&
        rows * 32 <= static_cast<unsigned>(sheet.GetHeight());
}

using imported_preview::Blend;
using imported_preview::Layer;
using imported_preview::Motion;

std::vector<LoadedSprite> loadImportedSprites(int id)
{
    std::vector<LoadedSprite> sprites;
#ifdef OSGT_QOL_BUNDLED_WEATHER
    if (const auto* rules = imported_preview::itemRules(id))
        for (size_t i = 0; i < rules->count; ++i)
        {
            const auto& rule = rules->sprites[i];
            if (auto sheet = loadImportedSheet(rule.texture, false, rule.width, rule.height))
                sprites.push_back({&rule, std::move(sheet)});
        }
#endif
    return sprites;
}

void setupImportedPet(int id, void* avatar, ImportedClothing& entry)
{
    const auto* end = std::end(imported_preview::kPets);
    const auto* pet = std::lower_bound(std::begin(imported_preview::kPets), end, id, [](const auto& row, int key) {
        return row.id > key;
    });
    if (pet == end || pet->id != id || pet->motion > 38 ||
        !real::WardrobePetConstruct || !real::WardrobePetDestroy || !real::WardrobePetRender ||
        !real::WardrobePetSetup || !real::WardrobeWorldRenderer())
        return;
    std::string name = std::string("renderer_") + pet->texture;
    std::replace(name.begin(), name.end(), '/', '_');
    auto sheet = loadImportedSheet(name.c_str(), false);
    auto* carrier = clothingCarrier(5);
    if (!sheet || !carrier)
        return;
    // Keep the native pet object separate from the real avatar's pet,
    // including its follow history and timers.
    auto state = std::shared_ptr<void>(new uint64_t[96]{}, [](void* ptr) {
        real::WardrobePetDestroy(ptr);
        delete[] static_cast<uint64_t*>(ptr);
    });
    real::WardrobePetConstruct(state.get());
    const auto motion = carrier->m_effectTimeMS;
    carrier->m_effectTimeMS = pet->motion;
    real::WardrobePetSetup(state.get(), carrier->m_itemID, at(avatar, kNetRenderData));
    carrier->m_effectTimeMS = motion;
    write(state.get(), kPetSurface, sheet.get());
    if (real::WardrobePetForcePos)
    {
        const auto origin = read<CL_Vec2f>(at(avatar, kNetRenderData), kRenderPosition);
        const bool left = read<uint8_t>(at(avatar, kNetRenderData), kRenderFacingLeft) != 0;
        real::WardrobePetForcePos(state.get(), &origin, left);
    }
    entry.petSheet = std::move(sheet);
    entry.nativePet = std::move(state);
}

bool drawNativeImportedPets(void* renderer, void* data, const CL_Vec2f& scale, bool left, float alpha)
{
    bool drew = false;
    if (drawingShadow || !real::WardrobePetRender)
        return drew;
    for (const auto& entry : wardrobe.imported)
        if (entry.nativePet && read<int>(entry.nativePet.get(), kPetHistoryLength) > 0)
        {
            real::WardrobePetRender(at(renderer, kRendererPet), entry.nativePet.get(), data, &scale, left, alpha);
            drew = true;
        }
    return drew;
}

thread_local bool nativePetPass = false;
void renderAvatarPet(void* renderer, bool left, float alpha, const CL_Vec2f* scale)
{
    if (importedAvatarDrawing && drawingPreview(renderer) && !drawingShadow)
    {
        nativePetPass = drawNativeImportedPets(renderer, read<void*>(renderer, kRendererData), *scale, left, alpha);
        if (nativePetPass)
            return;
    }
    real::WardrobeAvatarPet(renderer, left, alpha, scale);
}

std::vector<LoadedBurst> loadImportedBursts(int id)
{
    std::vector<LoadedBurst> bursts;
#ifdef OSGT_QOL_BUNDLED_WEATHER
    if (const auto* rules = imported_preview::itemRules(id))
        for (size_t i = 0; i < rules->burstCount; ++i)
        {
            const auto& rule = rules->bursts[i];
            if (auto sheet = loadImportedSheet(rule.texture, false, rule.width, rule.height))
                bursts.push_back({&rule, std::move(sheet)});
        }
#endif
    return bursts;
}

void spawnImportedParticle(void* data, const LoadedBurst& source)
{
    if (wardrobe.bursts.size() >= 128)
        return;
    const auto anchor = read<CL_Vec2f>(data, kRenderPosition);
    const bool left = read<uint8_t>(data, kRenderFacingLeft) != 0;
    const auto& rule = *source.rule;
    const CL_Vec2f position(anchor.x + (left ? -rule.offsetX : rule.offsetX), anchor.y + rule.offsetY);
    wardrobe.bursts.push_back({source, position, wardrobe.importedTarget, left, 0.f});
}

void emitImportedBursts(void* data, imported_preview::Event event)
{
    if (event == imported_preview::Event::Punch && wardrobe.effectOverride >= 0)
        return;
    const auto emit = [&](const std::vector<LoadedBurst>& bursts) {
        for (const auto& source : bursts)
            if (source.rule->event == event)
                spawnImportedParticle(data, source);
    };
    if (event == imported_preview::Event::Punch && wardrobe.standaloneEffect)
        emit(wardrobe.standaloneBursts);
    else
        for (const auto& entry : wardrobe.imported)
            emit(entry.bursts);
}

Surface::eBlendingMode importedBlend(Blend blend)
{
    return blend == Blend::Additive ? Surface::BLENDING_ADDITIVE :
        blend == Blend::Normal ? Surface::BLENDING_NORMAL : Surface::BLENDING_PREMULTIPLIED_ALPHA;
}

void drawImportedBursts(unsigned tint)
{
    if (drawingShadow || wardrobe.bursts.empty() || !real::WardrobeCamera || !real::WardrobeCameraAnim)
        return;
    void* camera = real::WardrobeCamera();
    if (!camera)
        return;
    const CL_Vec2f pivot(0.f, 0.f);
    for (const auto& burst : wardrobe.bursts)
    {
        const auto& rule = *burst.source.rule;
        auto* sheet = burst.source.sheet.get();
        if (rule.x < 0 || rule.y < 0 || (rule.x + 1) * rule.width > sheet->GetWidth() ||
            (rule.y + 1) * rule.height > sheet->GetHeight())
            continue;
        const float t = burst.elapsed;
        const float facing = burst.left ? -1.f : 1.f;
        const float dx = burst.target.x - burst.position.x, dy = burst.target.y - burst.position.y;
        const CL_Vec2f position(burst.position.x + facing * t * rule.velocityX,
            burst.position.y + t * rule.velocityY + (rule.gravity ? 140.f * t * t : 0.f));
        CL_Vec2f scale(rule.scaleX, rule.scaleY);
        float angle = facing * (rule.angle + rule.rotation * t);
        if (rule.beam)
        {
            scale.x *= std::min(8.f, std::hypot(dx, dy) / rule.width);
            angle += facing * std::atan2(dy, facing * dx) * 57.2957795f;
        }
        const float alpha = rule.alpha * (rule.fade ? 1.f - t / rule.lifetime : 1.f);
        const unsigned color = (tint & 0xffffff00u) | static_cast<unsigned>(std::max(0.f, std::min(1.f, alpha)) * (tint & 255u));
        const auto originalBlend = sheet->m_blendingMode;
        sheet->SetBlendingMode(importedBlend(rule.blend));
        real::WardrobeCameraAnim(camera, sheet, rule.x, rule.y, &position, &scale,
            rule.beam ? (burst.left ? ALIGNMENT_RIGHT_CENTER : ALIGNMENT_LEFT_CENTER) : ALIGNMENT_CENTER,
            color, angle, &pivot, burst.left != rule.flipX, false, 0);
        sheet->SetBlendingMode(originalBlend);
    }
}

bool hasLayer(const ImportedClothing& entry, Layer layer)
{
    return std::any_of(entry.sprites.begin(), entry.sprites.end(), [layer](const auto& sprite) {
        return sprite.rule->layer == layer;
    });
}

void updateImportedSprites(void* data)
{
    if (!hasImportedClothing() && !wardrobe.standaloneEffect)
        return;
    const auto pos = read<CL_Vec2f>(data, kRenderPosition);
    const auto velocity = read<CL_Vec2f>(data, kRenderVelocity);
    const bool onGround = read<uint8_t>(data, kRenderOnGround) != 0;
    const bool left = read<uint8_t>(data, kRenderFacingLeft) != 0;
    const float dt = std::min(.1f, std::max(0.f, read<float>(data, kRenderDelta)));
    wardrobe.importedAttack = std::max(0.f, wardrobe.importedAttack - dt);
    for (auto& burst : wardrobe.bursts)
        burst.elapsed += dt;
    wardrobe.bursts.erase(std::remove_if(wardrobe.bursts.begin(), wardrobe.bursts.end(), [](const auto& burst) {
        return burst.elapsed >= burst.source.rule->lifetime;
    }), wardrobe.bursts.end());
    const Motion motion = wardrobe.importedAttack > 0.f ? Motion::Punch :
        !onGround && velocity.y < -.1f ? Motion::Jump :
        !onGround && velocity.y > .1f ? Motion::Fall :
        std::abs(velocity.x) > .1f ? Motion::Move : Motion::Idle;
    for (auto& entry : wardrobe.imported)
    {
        for (auto& particle : entry.bursts)
        {
            if (particle.rule->event != imported_preview::Event::Ambient)
                continue;
            particle.nextEmission -= dt;
            if (particle.nextEmission > 0.f)
                continue;
            spawnImportedParticle(data, particle);
            particle.nextEmission = particle.rule->interval;
        }
        if (entry.nativePet)
            real::WardrobePetUpdate(entry.nativePet.get(), data, dt);
        if (entry.sprites.empty())
            continue;
        entry.elapsed += dt;
        entry.motionElapsed = entry.motion == motion ? entry.motionElapsed + dt : 0.f;
        entry.motion = motion;
        if (!hasLayer(entry, Layer::Pet))
            continue;

        const CL_Vec2f target(pos.x + (left ? 35.f : -35.f), pos.y + (onGround ? 0.f : -12.f));
        const CL_Vec2f distance(target.x - entry.petPosition.x, target.y - entry.petPosition.y);
        if (!entry.petReady || std::abs(distance.x) + std::abs(distance.y) > 512.f)
            entry.petPosition = target;
        else
        {
            const float follow = 1.f - std::exp(-9.f * dt);
            entry.petPosition.x += distance.x * follow;
            entry.petPosition.y += distance.y * follow;
        }
        entry.petReady = true;
    }
}

void animatedFrame(const ImportedClothing& entry, const imported_preview::SpriteRule& rule, int& x, int& y)
{
    const imported_preview::Clip* active = nullptr;
    const imported_preview::Clip* idle = nullptr;
    for (size_t i = 0; i < rule.clipCount; ++i)
    {
        const auto& clip = rule.clips[i];
        if (clip.motion == entry.motion || (entry.motion == Motion::Fall && rule.layer == Layer::Pet &&
                                            clip.motion == Motion::Jump))
        {
            active = &clip;
            break;
        }
        if (clip.motion == Motion::Any)
            active = &clip;
        if (!idle && clip.motion == Motion::Idle)
            idle = &clip;
    }
    if (!active)
        active = idle;
    if (!active)
        return;
    unsigned duration = 0;
    for (size_t i = 0; i < active->count; ++i)
        duration += active->frames[i].duration;
    const float seconds = active->motion == entry.motion ? entry.motionElapsed : entry.elapsed;
    auto elapsed = static_cast<unsigned>(seconds * 1000.f);
    elapsed = active->loop ? elapsed % duration : std::min(elapsed, duration - 1);
    for (size_t i = 0; i < active->count; ++i)
    {
        const auto& frame = active->frames[i];
        if (elapsed < frame.duration)
        {
            x = frame.x;
            y = frame.y;
            return;
        }
        elapsed -= frame.duration;
    }
}

void drawImportedLayer(Layer layer, float x, float y, const CL_Vec2f& avatarScale, unsigned tint, bool left)
{
    if (!real::WardrobeCamera || !real::WardrobeCameraAnim)
        return;
    void* camera = real::WardrobeCamera();
    if (!camera)
        return;
    for (const auto& entry : wardrobe.imported)
        for (const auto& sprite : entry.sprites)
        {
            const auto& rule = *sprite.rule;
            if (rule.layer != layer || (layer == Layer::Transform && entry.info->id != wardrobe.transformedItem) ||
                (drawingShadow && !rule.drawShadow) ||
                (rule.facing && left != (rule.facing < 0)) ||
                (rule.motion != Motion::Any && rule.motion != entry.motion))
                continue;
            if (layer == Layer::Pet && (!entry.petReady || drawingShadow))
                continue;
            int frameX = rule.x, frameY = rule.y;
            animatedFrame(entry, rule, frameX, frameY);
            auto* sheet = sprite.sheet.get();
            if ((frameX + 1) * rule.width > sheet->GetWidth() ||
                (frameY + 1) * rule.height > sheet->GetHeight())
                continue;
            const float sign = left ? -1.f : 1.f;
            const CL_Vec2f origin = layer == Layer::Pet ? entry.petPosition : CL_Vec2f(x, y);
            const CL_Vec2f pos(origin.x + sign * rule.offsetX * avatarScale.x,
                               origin.y + rule.offsetY * avatarScale.y);
            CL_Vec2f scale(avatarScale.x * rule.scaleX, avatarScale.y * rule.scaleY);
            float angle = rule.angle * sign;
            if (rule.stretchToTarget)
            {
                const float dx = wardrobe.importedTarget.x - pos.x, dy = wardrobe.importedTarget.y - pos.y;
                scale.x *= std::min(8.f, std::hypot(dx, dy) / rule.width);
                angle += std::atan2(dy, dx * sign) * 57.2957795f * sign;
            }
            const auto originalBlend = sheet->m_blendingMode;
            sheet->SetBlendingMode(importedBlend(rule.blend));
            const CL_Vec2f pivot(0.f, 0.f);
            real::WardrobeCameraAnim(camera, sheet, frameX, frameY, &pos, &scale,
                left ? rule.leftAlignment : rule.rightAlignment, tint, angle, &pivot,
                left != rule.flipX, rule.flipY, 0);
            sheet->SetBlendingMode(originalBlend);
        }
}

thread_local Layer handLayer = Layer::Hand;
thread_local bool drawingHand = false;

void renderImportedFrontArm(void* renderer, float x, float y, float angle, int item,
                            int skin, int tint, bool left, int variant)
{
    const bool previous = drawingHand;
    const Layer previousLayer = handLayer;
    drawingHand = importedAvatarDrawing && drawingPreview(renderer);
    handLayer = Layer::Hand;
    real::WardrobeFrontArm(renderer, x, y, angle, item, skin, tint, left, variant);
    drawingHand = previous;
    handLayer = previousLayer;
}

void renderImportedBackArm(void* renderer, float x, float y, int item, int skin, int tint,
                           float angle, bool left)
{
    const bool previous = drawingHand;
    const Layer previousLayer = handLayer;
    drawingHand = importedAvatarDrawing && drawingPreview(renderer);
    handLayer = Layer::BackHand;
    real::WardrobeBackArm(renderer, x, y, item, skin, tint, angle, left);
    drawingHand = previous;
    handLayer = previousLayer;
}

void cameraAnim(void* camera, SurfaceAnim* sheet, int x, int y, const CL_Vec2f* pos,
                const CL_Vec2f* scale, eAlignment alignment, unsigned tint, float angle,
                const CL_Vec2f* pivot, bool left, bool flipY, int padding)
{
    const auto& hand = wardrobe.imported[5];
    if (drawingHand && hand.sheet && hand.sheet.get() == sheet && hasLayer(hand, handLayer))
    {
        drawImportedLayer(handLayer, pos->x, pos->y, *scale, tint, left);
        return;
    }
    real::WardrobeCameraAnim(camera, sheet, x, y, pos, scale, alignment, tint, angle, pivot, left, flipY, padding);
}

void renderImportedHat(void* renderer, float x, float y, int item, int tint, bool left)
{
    if (!importedAvatarDrawing || !drawingPreview(renderer) || !item || !wardrobe.imported[0].info)
        return real::WardrobeRenderHat(renderer, x, y, item, tint, left);
    const auto& entry = wardrobe.imported[0];
    if (!hasLayer(entry, Layer::Hat) && !hasLayer(entry, Layer::BackHat))
        return real::WardrobeRenderHat(renderer, x, y, item, tint, left);
    drawImportedLayer(Layer::Hat, x, y, read<CL_Vec2f>(renderer, kRendererClothingScale), tint, left);
}

bool drawWearableLayer(void* renderer, unsigned slot, Layer layer, Layer sibling,
                       float x, float y, int item, int tint, bool left)
{
    if (!importedAvatarDrawing || !drawingPreview(renderer) || item != kClothingCarriers[slot])
        return false;
    const auto& entry = wardrobe.imported[slot];
    if (!hasLayer(entry, layer) && !hasLayer(entry, sibling))
        return false;
    drawImportedLayer(layer, x, y, read<CL_Vec2f>(renderer, kRendererClothingScale), tint, left);
    return true;
}

void renderImportedEyeWear(void* renderer, float x, float y, int item, int tint, bool left)
{
    if (!drawWearableLayer(renderer, 4, Layer::Face, Layer::Face, x, y, item, tint, left))
        real::WardrobeRenderEyeWear(renderer, x, y, item, tint, left);
}

void renderImportedHair(void* renderer, float x, float y, int item, int tint, bool left)
{
    if (!drawWearableLayer(renderer, 7, Layer::Hair, Layer::BackHair, x, y, item, tint, left))
        real::WardrobeRenderHair(renderer, x, y, item, tint, left);
}

void renderImportedChest(void* renderer, float x, float y, int item, int tint,
                         bool left, bool alternate, bool behind)
{
    const auto layer = behind ? Layer::BackChest : Layer::Chest;
    const auto sibling = behind ? Layer::Chest : Layer::BackChest;
    if (!drawWearableLayer(renderer, 8, layer, sibling, x, y, item, tint, left))
        real::WardrobeRenderChest(renderer, x, y, item, tint, left, alternate, behind);
}

void renderImportedShoes(void* renderer, float x, float y, int item, float angle,
                         int tint, int shoeTint, bool left, bool layer)
{
    if (!importedAvatarDrawing || !drawingPreview(renderer) || !item ||
        !hasLayer(wardrobe.imported[3], Layer::Shoes))
        return real::WardrobeRenderShoes(renderer, x, y, item, angle, tint, shoeTint, left, layer);
    if (importedShoesDrawn)
        return;
    importedShoesDrawn = true;
    drawImportedLayer(Layer::Shoes, x, y, read<CL_Vec2f>(renderer, kRendererClothingScale), shoeTint, left);
}

void renderFrontpack(void* renderer, float x, float y, int item, unsigned color, bool left)
{
    if (!importedAvatarDrawing || !drawingPreview(renderer))
        return real::WardrobeRenderFrontpack(renderer, x, y, item, color, left);
    if (!hasLayer(wardrobe.imported[6], Layer::Front))
        real::WardrobeRenderFrontpack(renderer, x, y, item, color, left);
    drawImportedLayer(Layer::Front, x, y, read<CL_Vec2f>(renderer, kRendererClothingScale), color, left);
}

struct DrawFrame
{
    ItemInfo* item = nullptr;
    SurfaceAnim* sheet = nullptr;
    uint8_t x = 0, y = 0;
    int visualEffect = 0;
};
using DrawFrames = std::array<DrawFrame, kClothingSlots>;
thread_local const DrawFrames* importedDraw = nullptr;

// Scope frame metadata and texture substitution to the native draw. No
// imported item ID reaches the client's outfit, item table or touch logic.
class ImportedDraw
{
  public:
    ImportedDraw() : previous_(importedDraw) { importedDraw = &frames_; }
    ~ImportedDraw()
    {
        for (const auto& frame : frames_)
        {
            if (!frame.item)
                continue;
            frame.item->m_frameX = frame.x;
            frame.item->m_frameY = frame.y;
            frame.item->m_visualEffect = frame.visualEffect;
        }
        importedDraw = previous_;
    }

    uint16_t include(const ImportedClothing& entry, bool avatar = false)
    {
        if (!entry.info || !entry.sheet)
            return 0;
        const auto& item = *entry.info;
        auto* carrier = clothingCarrier(item.slot);
        if (!carrier)
            return 0;
        frames_[item.slot == kArtifactSlot ? 5 : item.slot] =
            {carrier, entry.sheet.get(), carrier->m_frameX, carrier->m_frameY, carrier->m_visualEffect};
        carrier->m_frameX = item.column;
        carrier->m_frameY = item.row;
        if (avatar && item.slot == 6 && (item.column + 2) * 32 <= static_cast<unsigned>(entry.sheet->GetWidth()))
        {
            const auto* end = std::end(imported_preview::kAnimatedBack);
            const auto* match = std::lower_bound(std::begin(imported_preview::kAnimatedBack), end, item.id,
                [](const auto& row, int id) { return row.id > id; });
            if (match != end && match->id == item.id)
                carrier->m_visualEffect = 4;
        }
        return carrier->m_itemID;
    }

  private:
    DrawFrames frames_{};
    const DrawFrames* previous_;
};

SurfaceAnim* tileSheet(void* manager, uint16_t item, bool icon)
{
    auto* original = real::WardrobeTileSheet(manager, item, icon);
    if (importedDraw)
        for (const auto& frame : *importedDraw)
            if (frame.item && frame.item->m_itemID == item)
            {
                if (original)
                    frame.sheet->SetBlendingMode(original->m_blendingMode);
                return frame.sheet;
            }
    return original;
}

void iconDraw(EntityComponent* component, VariantList* args)
{
    const auto found = importedIcons.find(component);
    if (found == importedIcons.end())
        return real::WardrobeIconDraw(component, args);
    ImportedDraw draw;
    if (draw.include(found->second))
        real::WardrobeIconDraw(component, args);
}

void avatarDraw(void* renderer, void* data, float x, float y, unsigned tint, const CL_Vec2f* scale, bool flag)
{
    if (!visualOwner || data != at(visualOwner, kNetRenderData) ||
        (!hasImportedClothing() && !wardrobe.standaloneEffect))
        return real::WardrobeAvatarDraw(renderer, data, x, y, tint, scale, flag);

    // Render reads the cached outfit as well as the avatar's transmutation
    // outfits. Substitute both only for this draw and restore them together.
    void* avatar = visualOwner;
    const auto saved = read<NativeClothing>(avatar, kNetClothing);
    const auto savedRender = read<Outfit>(data, kRenderClothing);
    auto clothing = saved;
    auto rendered = savedRender;
    ImportedDraw draw;
    for (size_t slot = 0; slot < kClothingSlots; ++slot)
        if (const uint16_t id = draw.include(wardrobe.imported[slot], true))
            rendered[slot] = clothing[0][slot] = clothing[1][slot] = id;
    write(avatar, kNetClothing, clothing);
    write(data, kRenderClothing, rendered);
    const bool previous = importedAvatarDrawing;
    const bool previousShoes = importedShoesDrawn;
    importedShoesDrawn = false;
    const bool previousPetPass = nativePetPass;
    nativePetPass = false;
    importedAvatarDrawing = true;
    const bool left = read<uint8_t>(data, kRenderFacingLeft) != 0;
    drawImportedLayer(Layer::Behind, x, y, *scale, tint, left);
    const bool transformed = std::any_of(wardrobe.imported.begin(), wardrobe.imported.end(), [](const auto& entry) {
        return entry.info && entry.info->id == wardrobe.transformedItem && hasLayer(entry, Layer::Transform);
    });
    if (transformed)
    {
        write(renderer, kRendererData, data);
        drawImportedLayer(Layer::Transform, x, y, *scale, tint, left);
    }
    else
    {
        drawImportedLayer(Layer::BackHair, x, y, *scale, tint, left);
        drawImportedLayer(Layer::BackHat, x, y, *scale, tint, left);
        real::WardrobeAvatarDraw(renderer, data, x, y, tint, scale, flag);
    }
    if (!nativePetPass)
        drawNativeImportedPets(renderer, data, *scale, left, 1.f);
    nativePetPass = previousPetPass;
    drawImportedLayer(Layer::Pet, x, y, *scale, tint, left);
    drawImportedLayer(Layer::InFront, x, y, *scale, tint, left);
    drawImportedBursts(tint);
    importedAvatarDrawing = previous;
    importedShoesDrawn = previousShoes;
    write(data, kRenderClothing, savedRender);
    write(avatar, kNetClothing, saved);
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
    if (importedAvatarDrawing && drawingPreview(renderer))
    {
        drawImportedLayer(Layer::Back, x, y, read<CL_Vec2f>(renderer, kRendererClothingScale), color, facingLeft);
        if (hasLayer(wardrobe.imported[6], Layer::Back))
            return;
    }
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
    withVisualOutfit(at(avatar, kNetRenderData), [&] {
        const bool previous = drawingShadow;
        drawingShadow = true;
        real::WardrobeShadow(avatar);
        drawingShadow = previous;
    });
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
        if (visualOwner && visualOwner == read<void*>(data, kRenderDataOwner))
            updateImportedSprites(data);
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
        if (visualOwner && visualOwner == read<void*>(data, kRenderDataOwner))
            emitImportedBursts(data, imported_preview::Event::Jump);
        if (wardrobe.animatedDaVinci && visualOwner && visualOwner == read<void*>(data, kRenderDataOwner))
            wardrobe.wingFlapRemaining = kDaVinciFlapDuration;
    });
}

void respawn(void* data)
{
    withVisualOutfit(data, [&] { real::WardrobeRespawn(data); });
}

void updatePunch(void* data, bool active)
{
    const PunchSlot slot(visualOwner && data == at(visualOwner, kNetRenderData) ? data : nullptr);
    real::WardrobePunchUpdate(data, active);
}

void punch(void* data, Tile* tile)
{
    if (!tile)
        return real::WardrobePunch(data, tile);
    withVisualOutfit(data, [&] {
        if (!visualOwner || visualOwner != read<void*>(data, kRenderDataOwner))
            return real::WardrobePunch(data, tile);
        if (!wardrobe.standaloneEffect && wardrobe.effectOverride < 0)
            for (auto& entry : wardrobe.imported)
                if (entry.nativePet)
                    real::WardrobePetAttack(entry.nativePet.get(), .1f);
        wardrobe.importedAttack = .35f;
        wardrobe.importedTarget = CL_Vec2f(tile->x * 32.f + 16.f, tile->y * 32.f + 16.f);
        emitImportedBursts(data, imported_preview::Event::Punch);
        if (wardrobe.selected[5] == kBrick && !observedBrickPunch &&
            wardrobe.effectOverride < 0 && real::WardrobePetAttack) {
            void* pet = at(data, kRenderPet);
            if (read<uint16_t>(pet, kPetItem) == kBrick)
                real::WardrobePetAttack(pet, .1f);
        }
        const PunchSlot slot(data);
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
    RESOLVE_SYMBOL(WardrobeCamera);
    game.hookFunctionPattern(pattern::WardrobeCameraAnim, cameraAnim, &real::WardrobeCameraAnim);
    RESOLVE_SYMBOL(WardrobeSetupFrames);
    RESOLVE_SYMBOL(WardrobePunchInfoConstruct);
    RESOLVE_SYMBOL(WardrobePunchInfoDestroy);
    RESOLVE_SYMBOL(WardrobePunchInfoParse);
    game.hookFunctionPattern(pattern::WardrobePunchInfo, punchInfo, &real::WardrobePunchInfo);
    RESOLVE_SYMBOL(WardrobeSetSmoothing);
    RESOLVE_SYMBOL(WardrobeParticle);
    RESOLVE_SYMBOL(WardrobeItemIcon);
    RESOLVE_SYMBOL(WardrobeLocalPlayer);
    RESOLVE_SYMBOL(WardrobePetSetup);
    RESOLVE_SYMBOL(WardrobePetUpdate);
    RESOLVE_SYMBOL(WardrobePetAttack);
    RESOLVE_SYMBOL(WardrobePetConstruct);
    RESOLVE_SYMBOL(WardrobePetForcePos);
    RESOLVE_SYMBOL(WardrobePetDestroy);
    RESOLVE_SYMBOL(WardrobePetRender);
    game.hookFunctionPattern(pattern::WardrobeAvatarPet, renderAvatarPet, &real::WardrobeAvatarPet);
    game.hookFunctionPattern(pattern::WardrobeAvatarRender, renderAvatar, &real::WardrobeAvatarRender);
    game.hookFunctionPattern(pattern::WardrobeCalcColors, calcColors, &real::WardrobeCalcColors);
    game.hookFunctionPattern(pattern::WardrobeRenderFace, renderFace, &real::WardrobeRenderFace);
    game.hookFunctionPattern(pattern::WardrobeAvatarDraw, avatarDraw, &real::WardrobeAvatarDraw);
    game.hookFunctionPattern(pattern::WardrobeTileSheet, tileSheet, &real::WardrobeTileSheet);
    game.hookFunctionPattern(pattern::WardrobeIconDraw, iconDraw, &real::WardrobeIconDraw);
    game.hookFunctionPattern(pattern::WardrobeFrontArm, renderImportedFrontArm, &real::WardrobeFrontArm);
    game.hookFunctionPattern(pattern::WardrobeBackArm, renderImportedBackArm, &real::WardrobeBackArm);
    game.hookFunctionPattern(pattern::WardrobeRenderEyeWear, renderImportedEyeWear, &real::WardrobeRenderEyeWear);
    game.hookFunctionPattern(pattern::WardrobeRenderHair, renderImportedHair, &real::WardrobeRenderHair);
    game.hookFunctionPattern(pattern::WardrobeRenderChest, renderImportedChest, &real::WardrobeRenderChest);
    game.hookFunctionPattern(pattern::WardrobeRenderHat, renderImportedHat, &real::WardrobeRenderHat);
    game.hookFunctionPattern(pattern::WardrobeRenderShoes, renderImportedShoes, &real::WardrobeRenderShoes);
    game.hookFunctionPattern(pattern::WardrobeRenderFrontpack, renderFrontpack, &real::WardrobeRenderFrontpack);
    game.hookFunctionPattern(pattern::WardrobeRenderBackpack, renderBackpack, &real::WardrobeRenderBackpack);
    game.hookFunctionPattern(pattern::WardrobeShadow, renderShadow, &real::WardrobeShadow);
    game.hookFunctionPattern(pattern::WardrobeClothingModified, clothingModified, &real::WardrobeClothingModified);
    game.hookFunctionPattern(pattern::WardrobeCopyAvatar, copyAvatar, &real::WardrobeCopyAvatar);
    game.hookFunctionPattern(pattern::WardrobeUpdate, updateAvatar, &real::WardrobeUpdate);
    game.hookFunctionPattern(pattern::WardrobeClothingParticles, clothingParticles, &real::WardrobeClothingParticles);
    game.hookFunctionPattern(pattern::WardrobeJump, jump, &real::WardrobeJump);
    game.hookFunctionPattern(pattern::WardrobeRespawn, respawn, &real::WardrobeRespawn);
    game.hookFunctionPattern(pattern::WardrobePunchUpdate, updatePunch, &real::WardrobePunchUpdate);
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
    if ((previous.effectOverride >= 0 || previous.standaloneEffect) && previous.avatar)
    {
        wardrobe.world = previous.world;
        wardrobe.avatar = previous.avatar;
        wardrobe.effectOverride = previous.effectOverride;
        wardrobe.standaloneEffect = previous.standaloneEffect;
        wardrobe.standaloneSlot = previous.standaloneSlot;
        wardrobe.standaloneScript = previous.standaloneScript;
        wardrobe.standaloneBursts = previous.standaloneBursts;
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
    wardrobe.standaloneEffect = 0;
    wardrobe.standaloneScript.reset();
    wardrobe.standaloneBursts.clear();
    wardrobe.bursts.clear();
    if (mode < 0 && wardrobe.selected == Outfit{} && !hasImportedClothing())
        reset();
    return true;
}

int selectedEffect()
{
    return ownsPreview(wardrobe.avatar) ? wardrobe.effectOverride : -1;
}

std::string standaloneEffectKey(int id, const char* script)
{
    if (script && *script)
    {
        const auto* item = findImportedClothing(id);
        if (!item || !supportsImportedPunch(item->slot, findImportedPunch(id)))
            return {};
        return script;
    }
#ifdef OSGT_QOL_BUNDLED_WEATHER
    if (const auto* rules = imported_preview::itemRules(id))
        return rules->punchKey;
#endif
    return {};
}

int selectedStandaloneEffect()
{
    return ownsPreview(wardrobe.avatar) ? wardrobe.standaloneEffect : 0;
}

bool selectConfiguredEffect(int id)
{
    const bool xml = id >= kXmlEffectToken;
    const int origin = xml ? id - kXmlEffectToken : id;
    const auto* entry = findImportedClothing(origin);
    if (!entry)
        return false;
    auto bursts = xml ? loadImportedBursts(origin) : std::vector<LoadedBurst>{};
    auto script = xml ? std::shared_ptr<void>{} : loadImportedPunch(entry->slot, origin);
    const auto isPunch = [](const auto& burst) { return burst.rule->event == imported_preview::Event::Punch; };
    if (!script && std::none_of(bursts.begin(), bursts.end(), isPunch))
        return false;
    auto* avatar = previewAvatar();
    if (!avatar)
        return false;
    if (!ownsPreview(avatar))
    {
        wardrobe.avatar = avatar;
        wardrobe.world = real::GetApp()->GetGameLogic()->m_pWorld;
        wardrobe.preparedData = at(avatar, kNetRenderData);
    }
    wardrobe.effectOverride = -1;
    wardrobe.standaloneEffect = id;
    wardrobe.standaloneSlot = entry->slot;
    wardrobe.standaloneScript = std::move(script);
    wardrobe.standaloneBursts = std::move(bursts);
    wardrobe.bursts.clear();
    return true;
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
    {
        std::copy(wardrobe.selected.begin(), wardrobe.selected.end(), result.begin());
        for (size_t slot = 0; slot < result.size(); ++slot)
            if (wardrobe.imported[slot].info)
                result[slot] = wardrobe.imported[slot].info->id;
    }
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
        {
            if (importedClothingSelected(current[slot]))
                toggleImportedClothing(current[slot]);
            else
                toggle(current[slot]);
        }
        else if (const auto* imported = findImportedClothing(id))
        {
            if (imported->slot != slot)
                continue;
            const bool native = slot < kClothingSlots && id > 0 && static_cast<size_t>(id) < items.size() &&
                items[id].m_itemID == id && items[id].m_type == 20 && items[id].m_bodyPart == slot &&
                items[id].m_displayName == imported->name;
            if (native)
                toggle(id);
            else
                toggleImportedClothing(id);
        }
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
    wardrobe.imported[item.m_bodyPart] = {};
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
    if (wardrobe.selected == Outfit{} && !hasImportedClothing())
        reset();
    return true;
}

int importedClothingCarrier(int id)
{
    const auto* item = findImportedClothing(id);
    if (!item || !real::WardrobeSetupFrames || !real::WardrobeSetSmoothing || !real::WardrobeTileSheet ||
        !preview_texture::embedded(item->atlas).bytes)
        return 0;
    const auto* carrier = clothingCarrier(item->slot);
    return carrier ? carrier->m_itemID : 0;
}

bool toggleImportedTransformation()
{
    if (!ownsPreview(wardrobe.avatar))
        return false;
    if (wardrobe.transformedItem)
    {
        wardrobe.transformedItem = 0;
        return true;
    }
    for (const auto& entry : wardrobe.imported)
        if (hasLayer(entry, Layer::Transform))
        {
            wardrobe.transformedItem = entry.info->id;
            return true;
        }
    return false;
}

bool importedClothingSelected(int id)
{
    if (!ownsPreview(wardrobe.avatar))
        return false;
    return std::any_of(wardrobe.imported.begin(), wardrobe.imported.end(), [id](const auto& entry) {
        return entry.info && entry.info->id == id;
    });
}

bool toggleImportedClothing(int id)
{
    auto* avatar = previewAvatar();
    if (!avatar || !importedClothingCarrier(id))
        return false;
    const auto* item = findImportedClothing(id);
    const bool currentAvatar = ownsPreview(avatar);
    if (currentAvatar && wardrobe.imported[item->slot].info == item)
    {
        wardrobe.imported[item->slot] = {};
        if (item->slot == kArtifactSlot)
            wardrobe.needsRefresh = true;
        if (wardrobe.transformedItem == id)
            wardrobe.transformedItem = 0;
        if (wardrobe.selected == Outfit{} && !hasImportedClothing() && wardrobe.effectOverride < 0)
            reset();
        return true;
    }
    auto sheet = loadImportedSheet(item->atlas, false);
    if (!sheet || !hasFrame(*item, *sheet))
        return false;
    if (!currentAvatar)
        wardrobe = {};
    if (item->slot < kClothingSlots && wardrobe.selected[item->slot])
        toggle(wardrobe.selected[item->slot]);
    wardrobe.avatar = avatar;
    wardrobe.world = real::GetApp()->GetGameLogic()->m_pWorld;
    if (const auto* previous = wardrobe.imported[item->slot].info)
    {
        if (wardrobe.transformedItem == previous->id)
            wardrobe.transformedItem = 0;
    }
    auto& entry = wardrobe.imported[item->slot];
    entry = {item, std::move(sheet), loadImportedPunch(item->slot, id), loadImportedSprites(id), loadImportedBursts(id)};
    setupImportedPet(id, avatar, entry);
    if (item->slot == kArtifactSlot)
        wardrobe.needsRefresh = true;
    return true;
}

Entity* createImportedIcon(Entity* parent, int id)
{
    const auto* item = findImportedClothing(id);
    const int carrier = importedClothingCarrier(id);
    if (!carrier)
        return nullptr;
    auto sheet = loadImportedSheet(item->atlas, true);
    if (!sheet || !hasFrame(*item, *sheet))
    {
        sheet = loadImportedSheet(item->atlas, false);
        if (!sheet || !hasFrame(*item, *sheet))
            return nullptr;
    }
    Entity* icon = createIcon(parent, carrier);
    if (!icon)
        return nullptr;
    if (auto* component = icon->GetComponentByName("ItemRender"))
    {
        importedIcons.emplace(component, ImportedClothing{item, std::move(sheet)});
        icon->sig_onRemoved.connect([component](Entity*) { importedIcons.erase(component); });
    }
    return icon;
}
}
}
