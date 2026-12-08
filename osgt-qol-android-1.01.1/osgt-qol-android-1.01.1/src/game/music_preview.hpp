#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <sstream>
#include <vector>
#include <utility>

// Local-only GMSF data. No game, network, filesystem or audio APIs are used here.
namespace music_preview {
// NDK r17c's Android GNU STL omits std::to_string.
template<class Integer> inline std::string decimal(Integer value) {
    std::ostringstream s; s << value; return s.str();
}
struct Note { int type, row, volume; };
struct Cell { int x, row, type; std::vector<Note> notes; };
struct Song {
    int bpm=0, width=0;
    std::vector<Cell> cells;
    std::vector<std::vector<Note>> columns;
    int first=-1, last=-1;
    double columnMs() const { return bpm ? 15000.0/bpm : 0; }
};
inline bool audible(int t) { return t>=1 && t<=34 && t!=8 && t!=12 && t!=13 && t!=15; }
inline bool parse(const std::vector<uint8_t>& b, Song& out, std::string& error) {
    error.clear();
    auto fail=[&](const char* s){ error=s; return false; };
    if (b.size()<12 || std::memcmp(b.data(),"GMSF",4)) return fail("Invalid GMSF signature");
    if (b[4]!=1 || b[5]!=15 || b[10]!=14) return fail("Unsupported GMSF format");
    Song s; s.bpm=b[6]; s.width=b[8]+256*b[9];
    if (s.bpm<20 || s.bpm>200 || s.width<1 || s.width>4096) return fail("Invalid tempo or grid width");
    if (b.size()<12u+14u*s.width || b.size()>12u+168u*s.width+9u) return fail("Invalid GMSF length");
    s.columns.resize(s.width);
    size_t p=12;
    for(int y=0;y<14;++y) for(int x=0;x<s.width;++x) {
        if(p>=b.size()) return fail("Truncated grid");
        int t=b[p++]; if(!t) continue;
        if(t>34) return fail("Unknown sheet type");
        Cell c{x,y,t,{}};
        if(t==15) {
            if(b.size()-p<11) return fail("Truncated audio rack");
            int volume=b[p+10]; if(volume>100) return fail("Invalid rack volume");
            for(int k=0;k<5;++k) {
                int nt=b[p+2*k], row=b[p+2*k+1];
                if(!nt) continue;
                if(!audible(nt) || row>=14) return fail("Unsupported rack note");
                c.notes.push_back({nt,row,volume});
            }
            p+=11;
        } else if(audible(t)) c.notes.push_back({t,y,100});
        auto& col=s.columns[x]; col.insert(col.end(),c.notes.begin(),c.notes.end());
        s.cells.push_back(c);
        if(s.first<0 || x<s.first) s.first=x;
        s.last=std::max(s.last,x);
    }
    static const uint8_t trailer[]={77,69,84,65,0,70,83,77,71};
    if(b.size()!=p && (b.size()-p!=sizeof(trailer) || std::memcmp(b.data()+p,trailer,sizeof(trailer))))
        return fail("Unsupported GMSF trailer");
    if(s.first<0) return fail("Empty song");
    out=std::move(s); return true;
}
// Standard sheets from the 4.03 AdvanceSong mapping and Buildomatica. Rack is foreground.
inline int itemId(int t) {
    static const int ids[]={0,420,422,424,414,416,418,426,412,4634,4636,4638,4640,4642,4192,4632,5726,5728,5730,5370,6030,6032,6034,6808,6810,6812,7218,7220,7222,10528,10530,10532,10828,10830,10832};
    return t>=0 && t<35 ? ids[t] : 0;
}
inline int typeForItem(int item) {
    for(int t=1;t<=34;++t) if(itemId(t)==item)return t;
    return 0;
}
inline std::string samplePath(const Note& n) {
    if(!audible(n.type)||n.row<0||n.row>=14) return {};
    static const int pitch[]={24,22,20,18,17,15,13,12,10,8,6,5,3,1};
    const char* stem=nullptr; int offset=0;
    const int t=n.type;
    if(t==7) return "audio/notes/drum_"+decimal(n.row%7)+".wav";
    if(t==14) stem="spooky"; else if(t==19) stem="festive";
    else {
        const int starts[]={1,4,9,16,20,23,26,29,32};
        const char* names[]={"piano","bass","sax","flute","spanish_guitar","violin","lyre","electric_guitar","mexican_trumpet"};
        for(int k=0;k<9;++k) if(t>=starts[k] && t<=starts[k]+2) {
            stem=names[k]; offset=t==starts[k]+1?1:t==starts[k]+2?-1:0; break;
        }
    }
    return stem?std::string("audio/notes/")+stem+"_"+decimal(std::max(0,std::min(25,pitch[n.row]+offset)))+".wav":std::string();
}
struct Placement { int x,y,type,item,column; std::vector<Note> rack; };
// Preserve the original grid column; wrap at the right edge in 14-row staffs.
inline bool layout(const Song& s,int startX,int startY,int worldW,int worldH,std::vector<Placement>& out) {
    if(startX<0 || startY<0 || startX>=worldW || startY>=worldH || s.first<0) return false;
    const int span=worldW-startX;
    std::vector<Placement> p; p.reserve(s.cells.size());
    for(const auto& c:s.cells) {
        int col=c.x, x=startX+col%span, y=startY+14*(col/span)+c.row;
        if(y>=worldH) return false;
        p.push_back({x,y,c.type,itemId(c.type),c.x,c.type==15?c.notes:std::vector<Note>{}});
    }
    out.swap(p); return true;
}
// One repeat per end marker; reset nested repeats when revisiting their span.
// Bounded expansion guards hostile/malformed files. Multiple repeat ends in a column use topmost first.
inline bool timeline(const Song& s,std::vector<int>& out) {
    if(s.first<0 || s.last>=s.width) return false;
    std::vector<int> result;
    std::vector<std::vector<int>> begin(s.width), end(s.width);
    for(const auto& c:s.cells) {
        if(c.type==12) begin[c.x].push_back(c.row);
        if(c.type==13) end[c.x].push_back(c.row);
    }
    std::vector<uint8_t> used(size_t(s.width)*14,0);
    int x=s.first;
    while(x<=s.last) {
        if(result.size()>=65536) return false;
        result.push_back(x); int next=x+1;
        for(int row:end[x]) {
            size_t i=size_t(x)*14+row;
            if(used[i]) continue;
            used[i]=1; next=s.first;
            for(int q=x-1;q>=s.first;--q) if(std::find(begin[q].begin(),begin[q].end(),row)!=begin[q].end()) {next=q;break;}
            for(int q=next;q<x;++q) for(int r:end[q]) if(r!=row) used[size_t(q)*14+r]=0;
            break;
        }
        x=next;
    }
    out.swap(result); return true;
}
// Read notes from the local virtual sheet blocks, not the parsed song's audio columns.
// Ordinary sheet pitch comes from its physical world row, exactly as PickNoteFromY does.
inline std::vector<Note> notesAt(const std::vector<Placement>& placements,int column) {
    std::vector<Note> notes;
    for(const auto& p:placements) if(p.column==column) {
        const int type=typeForItem(p.item);
        if(type==15) notes.insert(notes.end(),p.rack.begin(),p.rack.end());
        else if(audible(type)) notes.push_back({type,p.y%14,100});
    }
    return notes;
}
// Only preview a missing background sheet; never obscure an already correct
// real sheet. The optional override applies to mismatched backgrounds only.
// Audio racks are foreground objects, so they never replace real foregrounds.
inline bool showWallpaper(const Placement& p,int realBackground,int realForeground,bool overlay) {
    if(p.type==15)return realForeground==0;
    return realBackground!=p.item&&(realBackground==0||overlay);
}
struct Preview {
    bool playing=false, sheets=false, overlayWallpapers=false;
    const void* world=nullptr;
    Song song;
    std::vector<Placement> placements;
    std::vector<int> order;
    std::vector<std::vector<Note>> noteColumns;
    size_t next=0;
    int activeColumn=-1;
    int staffWidth=0;
    int bpmOverride=0;
    double startedMs=0;
    int bpm() const { return bpmOverride?bpmOverride:song.bpm; }
    double columnMs() const { return bpm()>0?15000.0/bpm():0; }
    // Keep the fractional column position when tempo changes during playback.
    bool setBpm(int value,double now) {
        if(value<20||value>200||song.bpm<20)return false;
        const double oldStep=columnMs();
        if(playing&&oldStep>0&&now>=startedMs)
            startedMs=now-(now-startedMs)/oldStep*(15000.0/value);
        bpmOverride=value==song.bpm?0:value;
        return true;
    }
    void clear() { *this=Preview(); }
    void checkWorld(const void* w) { if(world!=w) clear(); }
    bool start(double now) {
        if(!world||!timeline(song,order))return false;
        noteColumns.assign(song.width,{});
        for(const auto& p:placements) {
            if(p.column<0||p.column>=song.width)continue;
            const int type=typeForItem(p.item);
            auto& notes=noteColumns[p.column];
            if(type==15)notes.insert(notes.end(),p.rack.begin(),p.rack.end());
            else if(audible(type))notes.push_back({type,p.y%14,100});
        }
        next=0;activeColumn=-1;startedMs=now;playing=true;return true;
    }
    void stop() { playing=false; next=0; activeColumn=-1; }
    template<class Emit> void tick(double now,Emit emit) {
        if(!playing) return;
        const double step=columnMs();
        if(now<startedMs || step<=0) {stop();return;}
        // Don't burst many stale columns after a stalled or backgrounded game thread.
        if(order.empty()) {stop();return;}
        const size_t due=static_cast<size_t>((now-startedMs)/step);
        if(due>=next) {
            activeColumn=order[due%order.size()];
            emit(noteColumns[activeColumn]);
            next=due+1;
        }
    }
};
} // namespace music_preview
