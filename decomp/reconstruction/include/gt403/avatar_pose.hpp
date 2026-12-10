#pragma once
#include <cstdint>
#include <stdexcept>
#include "gt403/turn_angle.hpp"

namespace gt403::AvatarPoseModel {
enum class Pose { zombie_arms, machine_gun, carry_egg, mekleth, celestius, mystical_lamp, garuda, arm_blades };
struct State {
    float a,b;
    std::uint8_t control;
    std::uint64_t object_avatar;
    bool returned;
};

// Bounded model of the observed fields, not an inferred full renderer layout.
inline State update(Pose pose, State state, float source_a,float source_b,float dt,
                    bool null_avatar,std::uint64_t avatar) {
    using TurnAngleModel::turn_toward;
    state.returned=false;
    if (null_avatar) {
        if (pose!=Pose::garuda && pose!=Pose::arm_blades) throw std::invalid_argument("unsupported null avatar");
        return state;
    }
    auto a=[&](float target,float step){state.a=turn_toward(state.a,target,step).stored;};
    auto b=[&](float target,float step){state.b=turn_toward(state.b,target,step).stored;};
    switch (pose) {
        case Pose::zombie_arms:
            a(270.0f-source_a*10.0f,dt*300.0f);
            b(280.0f-source_b*10.0f,dt*300.0f);
            break;
        case Pose::machine_gun:
            a(-30.0f,dt*800.0f);
            b(5.0f,dt*800.0f);
            break;
        case Pose::carry_egg:
            a(270.0f,dt*5000.0f);
            b(280.0f,dt*5000.0f);
            break;
        case Pose::mekleth:
            state.control=4;
            b(-250.0f,dt*1200.0f);
            state.returned=true;
            break;
        case Pose::celestius:
        case Pose::garuda:
            b(-250.0f,dt*1200.0f);
            a(0.0f,dt*1200.0f);
            state.returned=true;
            break;
        case Pose::mystical_lamp:
            b(-45.0f,dt*900.0f);
            state.returned=true;
            break;
        case Pose::arm_blades:
            state.object_avatar=avatar;
            state.control=4;
            b(-250.0f,dt*1200.0f);
            a(state.a+250.0f,dt*1200.0f);
            state.returned=true;
            break;
    }
    return state;
}
} // namespace gt403::AvatarPoseModel
