#pragma once
#include "gt403/music.hpp"
#include <cstdint>

namespace gt403 {
struct Vec2 { float x,y; };

// Offset labels record evidence. This structure is NOT a native layout.
struct RendererState {
    std::uint64_t world_08=0;
    std::uint64_t observer_e8=0;
    SongState song{};
    float elapsed_16c=0, rescan_170=0;
    float obelisk_17c=0, particle_180=0, timer_184=0;
    bool flag_188=false;
    std::uint64_t tile_190=0;
    int intensity_2af4=0;
    float angle_2af8=0;
    float timer_3ebc=0;
    bool flag_3ec0=false;
    float timer_3ec4=0;
    bool flag_3ec8=false;
    float clock_3f5c=0, clock_3f60=0;
};
struct RendererBridge {
    virtual ~RendererBridge()=default;
    virtual bool app_flag_1e4()=0;
    virtual float app_value_1ec()=0;
    virtual int delta_tick()=0;
    virtual void camera_update(Vec2,Vec2)=0;
    virtual void particle_update()=0;
    virtual void steam_update(std::uint64_t world)=0;
    virtual void fish_update()=0;
    virtual void observer_update(std::uint64_t observer,Vec2)=0;
    virtual int random_range(int low,int high)=0;
    virtual int random(int bound)=0;
    // Native condition: lock pointer exists and extra byte 9 bit 4 is clear.
    virtual bool music_lock_allows(std::uint64_t world)=0;
    virtual void advance_song(RendererState&)=0;
    virtual void calculate_song_ends(RendererState&)=0;
    // Value of C_ONE_THOUSAND[0] - 0.5f*C_ONE_THOUSAND[3].
    virtual float obelisk_divisor()=0;
    virtual void count_obelisks(RendererState&)=0;
    virtual std::uint16_t tile_item_id(std::uint64_t tile)=0;
    virtual bool item_type_28_is_18(std::uint16_t id)=0;
    virtual float random_range_float(float low,float high)=0;
    virtual Vec2 tile_center(std::uint64_t tile)=0;
    virtual void add_particle(int type,float x,float y,float a,float b,float c,int d)=0;
    virtual std::uint64_t pet_battle_count()=0;
    virtual void update_pet_battle(std::uint32_t index)=0;
    virtual std::uint64_t card_visual_count()=0;
    virtual bool card_visual_present(std::uint32_t index)=0;
    virtual void update_card_visual(std::uint32_t index)=0;
    virtual void update_npc_list()=0;
    virtual void update_pvp()=0;
    virtual void robot_update(int)=0;
    virtual void robot_projectile_update(float)=0;
    virtual int server_protocol()=0;
    virtual void update_channel_rects_with_empty_input()=0;
};

void SetWorld(RendererState&,std::uint64_t world) noexcept;
std::uint64_t GetTileMap(const RendererState&) noexcept;
void CheckTileItemAndForceToAlwaysAnimate(std::uint64_t tile) noexcept;
void OnPostUIRender(Vec2) noexcept;
// Ordinary finite clocks, valid world/tile handles and bounded collection sizes.
void OnUpdate(RendererState&,RendererBridge&,Vec2,Vec2);
}
