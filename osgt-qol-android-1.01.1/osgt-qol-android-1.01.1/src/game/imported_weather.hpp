#pragma once
#include <memory>

class Background;

namespace game
{
namespace imported_weather
{
bool available(int id);
std::unique_ptr<Background> create(int id, float worldWidth);
}
}
