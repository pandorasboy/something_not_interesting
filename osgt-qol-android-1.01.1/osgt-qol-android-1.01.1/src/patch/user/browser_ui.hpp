#pragma once
class Entity;
namespace browser_ui {
float previewCameraShift(float avatarScreenX, float viewWidth);
float beginHUD();
void endHUD(float activeWidth);
void addOptions(Entity* content, float x, float& y, unsigned font, float scale);
}
