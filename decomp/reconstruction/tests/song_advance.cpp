#include "gt403/song_advance.hpp"
#include <cstdlib>
#include <iostream>
#include <vector>
#include <array>
using namespace gt403;
#define C(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
struct Bridge:SongAdvanceBridge{
    int w=3,h=16,types=0,logic_reads=0;
    bool allowed=true,mute=false,logic_available=true;
    std::array<SongTile,48> tiles{};
    std::vector<std::string> events;
    std::vector<int> rows;
    SongState* mutate=nullptr;
    bool music_lock_allows()override{events.push_back("lock");return allowed;}
    int map_width()override{events.push_back("width");return w;}
    int map_height()override{events.push_back("height");return h;}
    const SongTile* tile_at(int x,int y)override{rows.push_back(y);return x>=0&&x<w&&y>=0&&y<h?&tiles.at(y*w+x):nullptr;}
    int item_type(const SongTile& tile)override{++types;return tile.foreground==42?99:0;}
    void play_super_music(int n,const std::string& s)override{events.push_back("super:"+std::to_string(n)+":"+s);if(mutate)mutate->current_column=4;}
    std::uint64_t get_game_logic()override{++logic_reads;return logic_available?99:0;}
    bool notes_muted(std::uint64_t id)override{C(id==99);return mute;}
    void play_sound_as_music(std::uint64_t id,const std::string& path,float gain)override{C(id==99&&gain==1.f);events.push_back(path);}
};
SongState state(int current,int first=0,int last=44){return SongState{current,-1,first,last,.15f,{}};}
int main(){
    struct Family{int id;const char* name;};
    const Family families[]={{414,"bass"},{420,"piano"},{4634,"sax"},{5726,"flute"},{6030,"spanish_guitar"},{6808,"violin"},{7218,"lyre"},{10528,"electric_guitar"},{10828,"mexican_trumpet"}};
    const std::array<int,14> notes{24,22,20,18,17,15,13,12,10,8,6,5,3,1};
    for(int row=0;row<14;++row){
        unsigned accepted=0;
        for(unsigned bg=0;bg<=65535;++bg)if(ClassifySongNote(static_cast<std::uint16_t>(bg),row))++accepted;
        C(accepted==30);
        for(const auto& f:families){
            const auto n=ClassifySongNote(f.id,row),sharp=ClassifySongNote(f.id+2,row),flat=ClassifySongNote(f.id+4,row);
            C(n&&sharp&&flat&&std::string(n->instrument)==f.name&&n->index==notes[row]&&sharp->index==notes[row]+1&&flat->index==notes[row]-1);
            C(!ClassifySongNote(f.id+1,row));
        }
        C(ClassifySongNote(4192,row)->index==notes[row]&&std::string(ClassifySongNote(4192,row)->instrument)=="spooky");
        C(ClassifySongNote(5370,row)->index==notes[row]&&std::string(ClassifySongNote(5370,row)->instrument)=="festive");
        C(ClassifySongNote(426,row)->index==row%7);
    }
    C(!ClassifySongNote(4640,0)&&!ClassifySongNote(4642,0)&&!ClassifySongNote(412,0));
    Bridge b;auto s=state(-1);AdvanceSong(s,"",b);C(b.events.empty());
    s=state(1);b.allowed=false;AdvanceSong(s,"",b);C(s.current_column==-1&&s.first_column==-1&&s.last_column==44&&b.events==std::vector<std::string>{"lock"});
    b=Bridge{};s=state(1);b.tiles[1].background=414;
    b.tiles[4].background=416;
    b.tiles[7].background=426;b.tiles[7].foreground=42;b.tiles[7].extra_present=true;b.tiles[7].extra_value_34=8;b.tiles[7].extra_text_18="score";
    b.tiles[10].background=4640;
    AdvanceSong(s,"",b);
    C(s.current_column==2&&SongRepeatStart(s,3)==1&&b.rows.size()==14&&b.types==14&&b.logic_reads==9);
    C((b.events==std::vector<std::string>{"lock","width","height","audio/notes/bass_24.wav","audio/notes/bass_23.wav","super:8:score","audio/notes/drum_2.wav"}));
    b.events.clear();b.rows.clear();b.logic_reads=0;s.current_column=1;AdvanceSong(s,"override",b);
    C(b.logic_reads==0&&(b.events==std::vector<std::string>{"lock","width","height","super:8:score"}));
    b.events.clear();b.rows.clear();b.logic_reads=0;s.current_column=1;b.mute=true;AdvanceSong(s,"",b);
    C(b.logic_reads==3&&(b.events==std::vector<std::string>{"lock","width","height","super:8:score"}));
    b=Bridge{};s=state(2);AdvanceSong(s,"",b);C(s.current_column==42);
    b.rows.clear();s.current_column=44;StoreSongRepeatStart(s,5,77);StoreSongRepeatCount(s,5,99);AdvanceSong(s,"",b);
    C(s.current_column==0&&(b.rows==std::vector<int>{14,15}));for(auto v:s.region_3eec)C(v==0);
    // Two repeat ends in one column: first selected repeat wins.
    b=Bridge{};s=state(5,1,44);
    // Current column 5 is column 2, starting row 1 (not implicitly aligned by native code).
    b.tiles[5].background=4642;b.tiles[5].repeat_0c=4;
    b.tiles[8].background=4642;b.tiles[8].repeat_0c=9;
    StoreSongRepeatStart(s,0,2);StoreSongRepeatStart(s,1,3);
    AdvanceSong(s,"",b);C(s.current_column==2&&SongRepeatCount(s,0)==4&&SongRepeatStart(s,1)==0&&SongRepeatCount(s,1)==0);
    // If target is before first, clamp; later repeat state is erased.
    b=Bridge{};s=state(5,3,44);b.tiles[5].background=4642;b.tiles[5].repeat_0c=1;StoreSongRepeatStart(s,0,1);StoreSongRepeatStart(s,5,9);StoreSongRepeatCount(s,5,8);
    AdvanceSong(s,"",b);C(s.current_column==3&&SongRepeatStart(s,5)==0&&SongRepeatCount(s,5)==0&&SongRepeatCount(s,0)==1);
    // Equal repeat count advances normally.
    b=Bridge{};s=state(1);b.tiles[1].background=4642;b.tiles[1].repeat_0c=5;StoreSongRepeatStart(s,0,0);StoreSongRepeatCount(s,0,5);
    AdvanceSong(s,"",b);C(s.current_column==2&&SongRepeatCount(s,0)==5);
    b=Bridge{};s=state(1);b.tiles[1].foreground=42;b.tiles[1].extra_present=true;b.tiles[1].extra_value_34=1;b.mutate=&s;
    AdvanceSong(s,"",b);C(s.current_column==5); // reload current after callback
    StoreSongRepeatStart(s,4,-1);C(SongRepeatStart(s,4)==-1&&s.region_3eec[16]==255&&s.region_3eec[19]==255);
    std::cout<<"AdvanceSong fixtures passed\n";
}
