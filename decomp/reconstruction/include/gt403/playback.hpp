#pragma once
#include <cstdint>
#include <functional>
#include <string>

namespace gt403 {
struct VolumeVariant {
    std::int32_t type; // native +0
    float value;      // +0x10
    bool has_signal;  // +0x28 non-null
};
using AudioHandle = std::uint64_t;
struct PlaybackBridge {
    virtual ~PlaybackBridge() = default;
    virtual VolumeVariant& music_volume() = 0;
    virtual void notify_variant_change(VolumeVariant&) = 0;
    virtual int emulated_platform_id() = 0;
    virtual bool contains_bass(const std::string&) = 0;
    // Captures the current target AND its Play dispatch before filename resolution.
    virtual std::function<AudioHandle(const std::string&,bool,bool,bool,bool)> capture_play() = 0;
    virtual std::string smart_filename(const std::string&) = 0;
    // Original acquires the audio manager again for this dispatch.
    virtual void set_volume_on_current_manager(AudioHandle,float) = 0;
};
void PlaySoundAsMusic(PlaybackBridge&,const std::string&,float);
}
