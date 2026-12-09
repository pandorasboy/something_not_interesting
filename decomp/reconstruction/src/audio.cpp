#include "gt403/audio.hpp"
#include <limits>

namespace gt403 {
bool AudioManagerAndroidModel::Init() const noexcept { return true; }
void AudioManagerAndroidModel::SetPriority(std::uint64_t, int) const noexcept {}
std::uint64_t AudioManagerAndroidModel::GetMusicChannel() const noexcept { return state.music_channel; }
std::uint64_t AudioManagerAndroidModel::GetMemoryUsed() const noexcept { return 0; }
void AudioManagerAndroidModel::Update() const noexcept {}

void AudioManagerAndroidModel::SetVol(std::uint64_t handle, float gain) {
    // Equality is intentionally checked before either sentinel.
    if (handle == state.music_channel) {
        SetMusicVol(gain);
        return;
    }
    if (handle == 0) return;
    if (handle == std::numeric_limits<std::uint64_t>::max()) {
        state.master_multiplier = gain;
        SetMusicVol(state.music_volume);
        return;
    }
    if (!bridge_.has_java_env()) return;
    const auto low = static_cast<std::uint32_t>(handle);
    // Interpret low 32 bits as a signed Java int without implementation-defined casts.
    const auto signed_handle = low <= 0x7fffffffu
        ? static_cast<std::int32_t>(low)
        : static_cast<std::int32_t>(static_cast<std::int64_t>(low) - 0x100000000LL);
    const float scaled = state.master_multiplier * gain;
    bridge_.sound_set_vol(signed_handle, scaled, scaled);
}

void AudioManagerAndroidModel::SetMusicVol(float gain) {
    if (bridge_.is_main_menu_music()) gain *= state.menu_multiplier;
    state.music_volume = gain;
    if (!bridge_.has_java_env()) return;
    bridge_.music_set_volume(gain * state.master_multiplier);
}
} // namespace gt403
