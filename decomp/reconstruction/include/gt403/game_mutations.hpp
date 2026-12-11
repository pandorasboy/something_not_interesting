#pragma once
#include "gt403/game_state.hpp"
#include <vector>
namespace gt403::GameMutationModel {
using GameStateModel::U;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
inline U SetDeleteFlagEmptyParticles(){return 1;}
inline U SetClothingItemNoTransmutation(U item){return item&65535;}
inline std::vector<U> SetNonzeroDisguise(U item,U flags){return {item,1,1,1,flags|0x14u};}
inline std::vector<U> CheckTurnOnDanceMasterWithoutNewTransition(bool active,U latched,float delta,float old){return {to_bits(active?old+delta:old),latched};}
inline U CheckRoboticWingsInactive(U inlineItem){return inlineItem;}
}
