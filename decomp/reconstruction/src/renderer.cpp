#include "gt403/renderer.hpp"
#include <algorithm>

namespace gt403 {
void SetWorld(RendererState& s,std::uint64_t world) noexcept { s.world_08=world; }
std::uint64_t GetTileMap(const RendererState& s) noexcept { return s.world_08+0x78; }
void CheckTileItemAndForceToAlwaysAnimate(std::uint64_t) noexcept {}
void OnPostUIRender(Vec2) noexcept {}

void OnUpdate(RendererState& s,RendererBridge& b,Vec2 a,Vec2 c) {
    const auto delta=[&b]{return static_cast<float>(b.delta_tick())/1000.f;};
    const auto negative_delta=[&b]{return static_cast<float>(b.delta_tick())/-1000.f;};
    s.clock_3f5c+=b.app_flag_1e4()?0.f:b.app_value_1ec()*1.2f;
    s.clock_3f60+=delta();
    b.camera_update(a,c);
    b.particle_update();
    b.steam_update(s.world_08);
    b.fish_update();
    if(s.observer_e8) b.observer_update(s.observer_e8,a);
    s.timer_3ebc+=delta();
    if(s.timer_3ebc>1.f) {s.timer_3ebc-=1.f;s.flag_3ec0=true;}
    s.timer_3ec4+=delta();
    if(s.timer_3ec4>0.3f) {s.timer_3ec4-=0.3f;s.flag_3ec8=true;}
    s.angle_2af8+=delta()*20.f;
    while(s.angle_2af8>=360.f) s.angle_2af8-=360.f;
    const int v=b.random_range(-5,5);
    int intensity=std::max(0,s.intensity_2af4+v);
    if(intensity<200) intensity+=3;
    s.intensity_2af4=std::min(intensity,255);
    if(b.random(30)==0) s.intensity_2af4=b.random_range(200,255);
    if(b.music_lock_allows(s.world_08)) {
        const auto d=delta();
        const auto interval=s.song.interval;
        s.elapsed_16c+=d;
        s.song.previous_column=s.song.current_column;
        const float cap=interval+interval;
        if(s.elapsed_16c>cap) s.elapsed_16c=cap;
        if(s.elapsed_16c>=interval) {
            b.advance_song(s);
            // The original reloads state after the external call.
            s.elapsed_16c-=s.song.interval;
            s.rescan_170-=s.song.interval;
            if(s.rescan_170<=0.f) {
                s.rescan_170+=3.f;
                b.calculate_song_ends(s);
            }
        }
    } else {
        s.song.first_column=-1;
        s.song.current_column=-1;
    }
    if(s.timer_184<0.f) {
        if(s.flag_188) {s.flag_188=false;s.timer_184+=0.1f;}
        s.timer_184+=negative_delta();
    } else if(!s.flag_188) {
        s.timer_184+=negative_delta();
    }
    const auto tick=b.delta_tick();
    s.obelisk_17c+=static_cast<float>(tick)/b.obelisk_divisor();
    if(s.obelisk_17c>=1.f) {
        s.obelisk_17c-=1.f;
        b.count_obelisks(s);
    }
    s.particle_180+=negative_delta();
    if(s.particle_180<=0.f) {
        if(!s.tile_190) s.particle_180=0.f;
        else {
            const auto id=b.tile_item_id(s.tile_190);
            if(b.item_type_28_is_18(id)) {
                const auto interval=b.random_range_float(10.f,240.f);
                s.particle_180+=interval;
                const float x=b.tile_center(s.tile_190).x;
                const float y=b.tile_center(s.tile_190).y;
                b.add_particle(106,x,y,0.f,1.f,0.f,0);
            }
        }
    }
    for(std::uint32_t i=0;i<b.pet_battle_count();++i) b.update_pet_battle(i);
    for(std::uint32_t i=0;i<b.card_visual_count();++i)
        if(b.card_visual_present(i)) b.update_card_visual(i);
    b.update_npc_list();
    b.update_pvp();
    b.robot_update(0);
    b.robot_projectile_update(0.f);
    if(b.server_protocol()>131) b.update_channel_rects_with_empty_input();
}
}
