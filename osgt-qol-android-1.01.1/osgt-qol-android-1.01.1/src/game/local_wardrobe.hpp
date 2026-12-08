#pragma once

#include <array>
#include <string>
#include <vector>

class Entity;

namespace game
{
namespace local_wardrobe
{
struct Choice
{
    int id;
    unsigned slot;
    std::string name;
};

constexpr int kLastPreviewEffect = 74;
bool selectEffect(int mode);
constexpr int kXmlEffectToken = 65536;
std::string standaloneEffectKey(int id, const char* script);
int selectedStandaloneEffect();
bool selectConfiguredEffect(int id);
int selectedEffect();
void initialize();
std::vector<Choice> choices();
Entity* createIcon(Entity* parent, int id);
using Selection = std::array<int, 10>;
void* previewAvatar();
Selection selection();
void restoreSelection(const Selection& items);
bool toggle(int id);
int importedClothingCarrier(int id);
bool importedClothingSelected(int id);
bool toggleImportedClothing(int id);
bool toggleImportedTransformation();
Entity* createImportedIcon(Entity* parent, int id);
bool selected(int id);
void reset();
void onKilled(void* data, void (*original)(void*));
}
}
