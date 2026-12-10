#pragma once

#include <cmath>

namespace gt403::TurnAngleModel {

struct Result {
    float value;
    float stored;
};

inline Result turn_toward(float current, float target, float maximum_step) {
    constexpr float full_turn = 360.0f;
    float delta = target - current;
    while (delta > full_turn) delta -= full_turn;
    while (delta < -full_turn) delta += full_turn;
    if (delta == 0.0f || maximum_step == 0.0f) return {current, current};

    float distance = std::fabs(delta);
    const float step = std::fmin(distance, maximum_step);
    float next = current + std::copysign(step, delta);
    while (next >= full_turn) next -= full_turn;
    while (next < 0.0f) next += full_turn;
    return {next, next};
}

}  // namespace gt403::TurnAngleModel
