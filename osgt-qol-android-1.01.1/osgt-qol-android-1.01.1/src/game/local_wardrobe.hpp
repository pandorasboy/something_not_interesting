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
int selectedEffect();
void initialize();
std::vector<Choice> choices();
Entity* createIcon(Entity* parent, int id);
using Selection = std::array<int, 9>;
void* previewAvatar();
Selection selection();
void restoreSelection(const Selection& items);
bool toggle(int id);
bool selected(int id);
void reset();
void onKilled(void* data, void (*original)(void*));
}
}
