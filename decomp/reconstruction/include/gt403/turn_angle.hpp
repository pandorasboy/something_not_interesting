#pragma once

#include <cmath>

namespace gt403::TurnAngleModel {

struct Result {
    float value;
    float stored;
};

inline Result turn_toward(float current, float target, float maximum_step) {
    constexpr float half_turn = 180.0f;
    constexpr float full_turn = 360.0f;
    const float delta = target - current;
    const float distance = std::fabs(delta);
    const float step = distance < maximum_step ? distance : maximum_step;

    float next;
    if (distance < half_turn) {
        next = current + (current < target ? step : -step);
    } else if (current <= target) {
        next = current - step;
        if (next < 0.0f) next += full_turn;
    } else {
        next = current + step;
        while (next >= full_turn) next -= full_turn;
    }
    return {next, next};
}

}  // namespace gt403::TurnAngleModel
