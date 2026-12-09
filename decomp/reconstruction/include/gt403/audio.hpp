#pragma once
#include <cstdint>

namespace gt403 {
// Semantic model, not the original object layout or vtable.
struct AudioState {
    std::uint64_t music_channel; // observed native offset 0x20
    float music_volume;          // 0x38
    float menu_multiplier;       // 0x50
    float master_multiplier;     // 0x68
};

struct AudioBridge {
    virtual ~AudioBridge() = default;
    virtual bool is_main_menu_music() = 0;
    virtual bool has_java_env() = 0;
    virtual void sound_set_vol(std::int32_t handle, float left, float right) = 0;
    virtual void music_set_volume(float gain) = 0;
};

class AudioManagerAndroidModel {
public:
    AudioState state;
    explicit AudioManagerAndroidModel(AudioState initial, AudioBridge& bridge)
        : state(initial), bridge_(bridge) {}
    virtual ~AudioManagerAndroidModel() = default;
    bool Init() const noexcept;
    void SetPriority(std::uint64_t handle, int priority) const noexcept;
    std::uint64_t GetMusicChannel() const noexcept;
    std::uint64_t GetMemoryUsed() const noexcept;
    void Update() const noexcept;
    void SetVol(std::uint64_t handle, float gain);
    virtual void SetMusicVol(float gain);
private:
    AudioBridge& bridge_;
};
} // namespace gt403
