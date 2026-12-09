#include "gt403/playback.hpp"

namespace gt403 {
void PlaySoundAsMusic(PlaybackBridge& b,const std::string& filename,float input_gain) {
    auto& volume=b.music_volume();
    if(volume.type==0) {
        volume.type=1;
        volume.value=0.f;
        if(volume.has_signal) b.notify_variant_change(volume);
    }
    // FMIN with finite second operand: unlike fminf, retain a NaN.
    float gain=volume.value*input_gain;
    if(gain>1.f) gain=1.f;
    if(b.emulated_platform_id()==0) {
        gain*=0.5f;
        if(b.contains_bass(filename)) gain*=0.7f;
    }
    // Ordered <= is false for NaN, consistent with the ARM comparison branches.
    if(gain<=0.f) return;
    auto play=b.capture_play();
    AudioHandle handle;
    {
        const auto resolved=b.smart_filename(filename);
        handle=play(resolved,false,false,false,false);
    }
    b.set_volume_on_current_manager(handle,gain);
}
}
