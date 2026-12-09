#include "gt403/song_advance.hpp"
#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
namespace gt403 {
namespace {
std::int32_t s32(std::uint32_t x) noexcept{return x<=0x7fffffffu?static_cast<std::int32_t>(x):static_cast<std::int32_t>(static_cast<std::int64_t>(x)-0x100000000LL);}
std::uint32_t word(int x) noexcept{return static_cast<std::uint32_t>(x);}
int add(int a,int b) noexcept{return s32(word(a)+word(b));}
int mul(int a,int b) noexcept{return s32(word(a)*word(b));}
int sdiv(int a,int b) noexcept{
    if(!b)return 0;
    if(a==std::numeric_limits<int>::min()&&b==-1)return a;
    return a/b;
}
int remainder(int a,int b,int q) noexcept{return s32(word(a)-word(b)*word(q));}
std::int32_t read_word(const SongState& s,unsigned slot){
    if(slot>=28)throw std::out_of_range("song repeat slot");
    std::uint32_t v=0;
    for(unsigned b=0;b<4;++b)v|=static_cast<std::uint32_t>(s.region_3eec[slot*4+b])<<(8*b);
    return s32(v);
}
void write_word(SongState& s,unsigned slot,std::int32_t v){
    if(slot>=28)throw std::out_of_range("song repeat slot");
    for(unsigned b=0;b<4;++b)s.region_3eec[slot*4+b]=static_cast<std::uint8_t>(word(v)>>(8*b));
}
struct Instrument {int base;const char* name;};
constexpr Instrument families[]={
    {414,"bass"},{420,"piano"},{4634,"sax"},{5726,"flute"},{6030,"spanish_guitar"},
    {6808,"violin"},{7218,"lyre"},{10528,"electric_guitar"},{10828,"mexican_trumpet"}
};
constexpr std::array<int,14> notes{24,22,20,18,17,15,13,12,10,8,6,5,3,1};
}
std::optional<SongNote> ClassifySongNote(std::uint16_t bg,int row){
    const char* instrument=nullptr;
    int offset=0;
    for(const auto& family:families){
        const int difference=static_cast<int>(bg)-family.base;
        if(difference==0||difference==2||difference==4){
            instrument=family.name;offset=difference==2?1:difference==4?-1:0;break;
        }
    }
    if(bg==4192)instrument="spooky";
    else if(bg==5370)instrument="festive";
    else if(bg==426)instrument="drum";
    if(!instrument)return std::nullopt;
    const int staff_row=row%14;
    if(bg==426){
        // Exact unsigned arithmetic from d69b80–d69c00, including negative remainder.
        const auto r=word(staff_row),clamp=word(std::max(staff_row,0));
        return SongNote{instrument,static_cast<int>(((clamp+6u)-((6u-r+clamp)%7u))%7u)};
    }
    if(staff_row<0)throw std::out_of_range("negative native note-table index");
    return SongNote{instrument,std::clamp(notes[static_cast<std::size_t>(staff_row)]+offset,0,25)};
}
std::int32_t SongRepeatStart(const SongState& s,unsigned row){if(row>=14)throw std::out_of_range("song row");return read_word(s,row);}
std::int32_t SongRepeatCount(const SongState& s,unsigned row){if(row>=14)throw std::out_of_range("song row");return read_word(s,row+14);}
void StoreSongRepeatStart(SongState& s,unsigned row,std::int32_t v){if(row>=14)throw std::out_of_range("song row");write_word(s,row,v);}
void StoreSongRepeatCount(SongState& s,unsigned row,std::int32_t v){if(row>=14)throw std::out_of_range("song row");write_word(s,row+14,v);}

void AdvanceSong(SongState& s,const std::string& override_name,SongAdvanceBridge& b){
    if(s.first_column==-1||s.last_column==-1||s.current_column==-1)return;
    if(!b.music_lock_allows()){
        s.first_column=s.current_column=-1;return;
    }
    // Width and height are separate global map lookups. The original snapshots
    // the current column after both and keeps these dimensions for this visit.
    const int width=b.map_width(),height=b.map_height();
    const int current=s.current_column;
    const int top=sdiv(current,width),column=remainder(current,width,top);
    int repeat_target=-1;
    for(unsigned i=0;i<14;++i){
        const auto row=static_cast<std::int64_t>(top)+i;
        if(row>=height)break;
        const auto* tile=b.tile_at(column,static_cast<int>(row));
        if(!tile)continue;
        const auto bg=tile->background;
        const auto note=ClassifySongNote(bg,static_cast<int>(row));
        // Foreground super-music is evaluated even for an unrecognized background
        // or when ordinary note audio is muted. The original uses a copied string.
        if(b.item_type(*tile)==99&&tile->extra_present&&tile->extra_value_34>0){
            const int value=tile->extra_value_34;
            const auto text=tile->extra_text_18;
            b.play_super_music(value,text);
        }
        if(bg==4640)StoreSongRepeatStart(s,i,current);
        else if(bg==4642&&repeat_target==-1){
            if(SongRepeatCount(s,i)<static_cast<int>(tile->repeat_0c)){
                repeat_target=SongRepeatStart(s,i);
                StoreSongRepeatCount(s,i,tile->repeat_0c);
            }else repeat_target=-1;
        }
        if(note&&override_name.empty()){
            const auto logic=b.get_game_logic();
            // The mute test assumes a valid game-logic object in native code.
            if(!b.notes_muted(logic)){
                const std::string filename=std::string("audio/notes/")+note->instrument+"_"+std::to_string(note->index)+".wav";
                if(b.get_game_logic()){
                    const auto receiver=b.get_game_logic();
                    b.play_sound_as_music(receiver,filename,1.f);
                }
            }
        }
    }
    int next;
    if(repeat_target==-1){
        // Reload the current column after all external calls.
        next=add(s.current_column,1);s.current_column=next;
        const auto quotient=sdiv(next,width);
        if(remainder(next,width,quotient)==0){
            next=mul(add(quotient,13),width);s.current_column=next;
        }
    }else{
        s.current_column=add(repeat_target,-1);
        if(repeat_target<=s.first_column)s.current_column=add(s.first_column,-1);
        next=add(s.current_column,1);s.current_column=next;
        for(unsigned i=0;i<14;++i)if(next<SongRepeatStart(s,i)){
            StoreSongRepeatStart(s,i,0);StoreSongRepeatCount(s,i,0);
        }
    }
    if(next>s.last_column){
        s.current_column=s.first_column;s.region_3eec.fill(0);
    }
}
}
