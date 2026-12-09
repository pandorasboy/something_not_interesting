#include "gt403/playback.hpp"
#include "gt403/renderer.hpp"
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>
using namespace gt403;
#define CHECK(e) do { if(!(e)) {std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);} } while(false)

struct Playback : PlaybackBridge {
    VolumeVariant vol{0,7.f,true};
    int platform=0;
    bool bass=true;
    std::vector<std::string> calls;
    float gain=0;
    VolumeVariant& music_volume() override {calls.push_back("volume");return vol;}
    void notify_variant_change(VolumeVariant& v) override {CHECK(v.type==1&&v.value==0.f);calls.push_back("notify");v.value=0.8f;}
    int emulated_platform_id() override {calls.push_back("platform");return platform;}
    bool contains_bass(const std::string&) override {calls.push_back("bass");return bass;}
    std::function<AudioHandle(const std::string&,bool,bool,bool,bool)> capture_play() override {
        calls.push_back("capture");
        return [this](const std::string& path,bool a,bool b,bool c,bool d){
            CHECK(path=="smart"&&!a&&!b&&!c&&!d);calls.push_back("play");return AudioHandle{17};
        };
    }
    std::string smart_filename(const std::string&) override {calls.push_back("resolve");return "smart";}
    void set_volume_on_current_manager(AudioHandle h,float g) override {CHECK(h==17);calls.push_back("set");gain=g;}
};
struct Render : RendererBridge {
    int tick=100, random_result=1, protocol=132;
    bool allow=true, item=true, paused=false;
    std::vector<std::string> calls;
    int delta_reads=0;
    bool app_flag_1e4() override {return paused;}
    float app_value_1ec() override {return 2.f;}
    int delta_tick() override {++delta_reads;return tick;}
    void camera_update(Vec2 a,Vec2 b) override {CHECK(a.x==1&&b.y==4);calls.push_back("camera");}
    void particle_update() override {calls.push_back("particle");}
    void steam_update(std::uint64_t world) override {CHECK(world==0x1000);calls.push_back("steam");}
    void fish_update() override {calls.push_back("fish");}
    void observer_update(std::uint64_t ptr,Vec2 a) override {CHECK(ptr==123&&a.x==1);calls.push_back("observer");}
    int random_range(int a,int b) override {
        if(a==-5) {CHECK(b==5);return -3;}
        CHECK(a==200&&b==255);return 230;
    }
    int random(int n) override {CHECK(n==30);return random_result;}
    bool music_lock_allows(std::uint64_t world) override {CHECK(world==0x1000);return allow;}
    void advance_song(RendererState& s) override {
        calls.push_back("advance");
        s.song.interval=.25f;
        s.elapsed_16c=.5f;
        s.rescan_170=.1f;
        s.song.current_column=9;
    }
    void calculate_song_ends(RendererState&) override {calls.push_back("rescan");}
    float obelisk_divisor() override {return 100.f;}
    void count_obelisks(RendererState&) override {calls.push_back("obelisks");}
    std::uint16_t tile_item_id(std::uint64_t t) override {CHECK(t==456);return 789;}
    bool item_type_28_is_18(std::uint16_t id) override {CHECK(id==789);return item;}
    float random_range_float(float a,float b) override {CHECK(a==10.f&&b==240.f);return 20.f;}
    Vec2 tile_center(std::uint64_t t) override {CHECK(t==456);calls.push_back("center");return {5.f,6.f};}
    void add_particle(int type,float x,float y,float a,float b,float c,int d) override {
        CHECK(type==106&&x==5&&y==6&&a==0&&b==1&&c==0&&d==0);calls.push_back("add");
    }
    std::uint64_t pet_battle_count() override {return 2;}
    void update_pet_battle(std::uint32_t i) override {calls.push_back("pet"+std::to_string(i));}
    std::uint64_t card_visual_count() override {return 2;}
    bool card_visual_present(std::uint32_t i) override {return i==1;}
    void update_card_visual(std::uint32_t i) override {calls.push_back("card"+std::to_string(i));}
    void update_npc_list() override {calls.push_back("npc");}
    void update_pvp() override {calls.push_back("pvp");}
    void robot_update(int i) override {CHECK(i==0);calls.push_back("robot");}
    void robot_projectile_update(float v) override {CHECK(v==0);calls.push_back("projectile");}
    int server_protocol() override {return protocol;}
    void update_channel_rects_with_empty_input() override {calls.push_back("channel");}
};
bool near(float a,float b){return std::fabs(a-b)<0.00001f;}
int main() {
    Playback p;
    PlaySoundAsMusic(p,"bass_note",2.f);
    CHECK(near(p.gain,.35f));
    const std::vector<std::string> expected{"volume","notify","platform","bass","capture","resolve","play","set"};
    CHECK(p.calls==expected);
    p.calls.clear();p.platform=1;p.vol.value=0.f;
    PlaySoundAsMusic(p,"silent",1.f);
    CHECK((p.calls==std::vector<std::string>{"volume","platform"}));
    p.calls.clear();p.vol.value=std::numeric_limits<float>::quiet_NaN();
    PlaySoundAsMusic(p,"unordered",1.f);
    CHECK(std::isnan(p.gain));
    Render b;RendererState s;
    SetWorld(s,0x1000);
    CHECK(GetTileMap(s)==0x1078);
    CheckTileItemAndForceToAlwaysAnimate(0);OnPostUIRender({1,2});
    s.observer_e8=123;s.tile_190=456;
    s.song.current_column=7;s.song.previous_column=3;s.song.interval=.1f;
    s.elapsed_16c=5.f;s.rescan_170=.2f;s.timer_184=-.01f;s.flag_188=true;
    s.timer_3ebc=.95f;s.timer_3ec4=.25f;s.angle_2af8=359.f;s.intensity_2af4=1;
    OnUpdate(s,b,{1,2},{3,4});
    CHECK(near(s.clock_3f5c,2.4f)&&near(s.clock_3f60,.1f));
    CHECK(s.flag_3ec0&&s.flag_3ec8&&near(s.timer_3ebc,.05f)&&near(s.timer_3ec4,.05f));
    CHECK(near(s.angle_2af8,1.f)&&s.intensity_2af4==3);
    CHECK(s.song.previous_column==7&&s.song.current_column==9);
    CHECK(near(s.elapsed_16c,.25f)&&near(s.rescan_170,2.85f));
    CHECK(!s.flag_188&&near(s.timer_184,-.01f)&&near(s.particle_180,19.9f));
    const std::vector<std::string> order{"camera","particle","steam","fish","observer","advance","rescan","obelisks","center","center","add","pet0","pet1","card1","npc","pvp","robot","projectile","channel"};
    CHECK(b.calls==order&&b.delta_reads==8);
    b.calls.clear();b.allow=false;b.protocol=131;b.paused=true;b.random_result=0;
    s.observer_e8=0;s.tile_190=0;s.particle_180=0.f;s.timer_184=.2f;s.flag_188=true;
    OnUpdate(s,b,{1,2},{3,4});
    CHECK(s.song.current_column==-1&&s.song.first_column==-1&&s.song.previous_column==7);
    CHECK(s.intensity_2af4==230&&s.particle_180==0&&near(s.timer_184,.2f)&&near(s.clock_3f5c,2.4f));
    CHECK((b.calls==std::vector<std::string>{"camera","particle","steam","fish","obelisks","pet0","pet1","card1","npc","pvp","robot","projectile"}));
    std::cout<<"Renderer and playback semantic fixtures passed\n";
}
