#include "gt403/audio.hpp"
#include "gt403/music.hpp"
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

using namespace gt403;
#define CHECK(expr) do { if (!(expr)) { std::cerr << __LINE__ << ": " #expr << '\n'; std::exit(1); } } while (false)

struct Bridge : AudioBridge {
    bool menu = false, env = true;
    int sounds = 0, music = 0;
    std::int32_t handle = 0;
    float left = 0, right = 0, gain = 0;
    bool is_main_menu_music() override { return menu; }
    bool has_java_env() override { return env; }
    void sound_set_vol(std::int32_t h, float l, float r) override {
        ++sounds; handle=h; left=l; right=r;
    }
    void music_set_volume(float g) override { ++music; gain=g; }
};
struct Map : MusicMap {
    int w=3, h=16, lookups=0, reads=0;
    std::vector<MusicTile> tiles = std::vector<MusicTile>(48);
    int width() override { return w; }
    int height() override { return h; }
    MusicTile tile_at(int x,int y) override { ++reads; return tiles.at(y*w+x); }
    int item_type(std::uint16_t id) override { ++lookups; return id==42 ? 99 : 0; }
};
struct Lock : LockTempo {
    bool present=false;
    int index=-1, value=-120, reads=0;
    bool has_lock_with_extra() override { return present; }
    int negative_id_index() override { return index; }
    int access_id(int i) override { CHECK(i==index); ++reads; return value; }
};
int main() {
    Bridge b;
    AudioManagerAndroidModel a({7, .5f, .5f, .25f}, b);
    CHECK(a.Init() && a.GetMusicChannel()==7 && a.GetMemoryUsed()==0);
    a.SetPriority(7, 99); a.Update();
    CHECK(b.sounds==0 && b.music==0 && a.state.music_volume==.5f);
    a.SetVol(0, .8f);
    CHECK(b.sounds==0 && b.music==0);
    a.SetVol(0x12345678ffffffffULL, 2.f);
    CHECK(b.sounds==1 && b.handle==-1 && b.left==.5f && b.right==.5f);
    a.SetVol(7, .75f);
    CHECK(b.music==1 && a.state.music_volume==.75f && b.gain==.1875f);
    b.menu=true;
    a.SetVol(std::numeric_limits<std::uint64_t>::max(), .5f);
    CHECK(a.state.master_multiplier==.5f && a.state.music_volume==.375f && b.gain==.1875f);
    b.env=false;
    a.SetMusicVol(2.f);
    CHECK(a.state.music_volume==1.f && b.music==2);
    a.SetVol(9, 1.f);
    CHECK(b.sounds==1);
    b.env=true; b.menu=false;
    a.state.music_channel=0; a.SetVol(0, .25f);
    CHECK(b.music==3 && b.gain==.125f);
    a.state.music_channel=std::numeric_limits<std::uint64_t>::max();
    a.SetVol(a.state.music_channel, 2.f);
    CHECK(b.music==4 && a.state.master_multiplier==.5f && b.gain==1.f);

    CHECK(musical_background(412) && musical_background(426));
    CHECK(!musical_background(411) && !musical_background(427));
    CHECK(musical_background(4638) && !musical_background(4639));
    CHECK(musical_background(4640) && !musical_background(4641) && musical_background(4642));
    CHECK(musical_background(10832) && !musical_background(10833));
    Map m; Lock lock;
    CHECK(FindMusic(m,false)==-1 && FindMusic(m,true)==-1);
    m.tiles[13*3+0].background=412;
    m.tiles[0*3+1].background=426;
    m.tiles[14*3+2]={42,0,true,1};
    m.reads=0; m.lookups=0;
    CHECK(FindMusic(m,false)==0 && m.reads==14 && m.lookups==13);
    CHECK(FindMusic(m,true)==44);
    SongState s{-1,-1,-1,88,.25f,{}};
    s.region_3eec.fill(0xff);
    CalculateSongEnds(s,m,lock);
    CHECK(s.first_column==0 && s.last_column==44 && s.current_column==0 && s.previous_column==0);
    CHECK(s.interval==.25f && s.region_3eec[0]==0xff);
    s.current_column=2; s.previous_column=1;
    lock.present=true;
    CalculateSongEnds(s,m,lock);
    CHECK(s.current_column==2 && s.previous_column==1 && s.interval==.15f && lock.reads==0);
    lock.index=3;
    CalculateSongEnds(s,m,lock);
    CHECK(s.interval==.125f && lock.reads==1);
    lock.value=0;
    CalculateSongEnds(s,m,lock);
    CHECK(std::isinf(s.interval) && std::signbit(s.interval));
    m.tiles.assign(48,MusicTile{});
    m.tiles[0]={42,0,true,0}; m.tiles[1]={42,0,false,2};
    lock.present=false;
    CalculateSongEnds(s,m,lock);
    CHECK(s.current_column==-1 && s.previous_column==-1 && s.first_column==-1 && s.last_column==44);
    for(auto byte:s.region_3eec) CHECK(byte==0);
    std::cout << "Audio and music semantic fixtures passed\n";
}
