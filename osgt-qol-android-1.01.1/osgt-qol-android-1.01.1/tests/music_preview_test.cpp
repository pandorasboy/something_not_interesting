#include "game/music_preview.hpp"
#include "game/stock_music_clock.hpp"
#include "game/stock_music_buffered_core.hpp"
#include <cassert>
#include <fstream>
#include <iostream>
#include <iterator>
using namespace music_preview;
static std::vector<uint8_t> fixture() {
    std::vector<uint8_t> b={'G','M','S','F',1,15,150,0,4,0,14,0};
    for(int row=0;row<14;++row) for(int x=0;x<4;++x) {
        int t=0; if(row==0&&x==0)t=12; if(row==0&&x==3)t=13;
        if(row==1&&x==1)t=1;
        if(row==3&&x==1)t=2;
        if(row==4&&x==2)t=15;
        b.push_back(t); if(t==15) b.insert(b.end(),{1,13,3,0,0,0,0,0,0,0,70});
    }
    b.insert(b.end(),{77,69,84,65,0,70,83,77,71}); return b;
}
int main(int argc,char** argv) {
    // Host model of the exact native accumulator, including its two-step cap
    // and one advance per update. Compare a biased smoothed delta to real time.
    stock_music_clock::FrameClock clock;
    int renderer=0,world=0,tiles=0;
    float corrected=0,stock=0,adjusted=0;
    double now=1000.;int correctNotes=0,stockNotes=0;
    const float step=.1f;
    assert(!clock.correction(&renderer,&world,&tiles,true,now,step,16,0,adjusted));
    double total=0;
    for(int i=0;i<600;++i) {
        const double elapsed=i%3==0?28.:11.;
        now+=elapsed;total+=elapsed;
        assert(clock.correction(&renderer,&world,&tiles,true,now,step,16,corrected,adjusted));
        corrected=std::min(step*2,adjusted+.016f);
        stock=std::min(step*2,stock+.016f);
        if(corrected>=step){corrected-=step;++correctNotes;}
        if(stock>=step){stock-=step;++stockNotes;}
    }
    assert(std::abs(correctNotes*step+corrected-total/1000.)<.0001);
    assert(std::abs(stockNotes*step+stock-total/1000.)>.1);
    assert(!clock.correction(&renderer,&world,&tiles,true,now+500,step,16,corrected,adjusted));
    assert(!clock.correction(&renderer,&world,&tiles,false,now+510,step,16,corrected,adjusted));
    assert(!clock.correction(&renderer,&world,&tiles,true,now+520,step,16,corrected,adjusted));
    assert(!clock.correction(&renderer,&world,&tiles,true,now+530,.2f,16,corrected,adjusted));
    int nextWorld=0;
    assert(!clock.correction(&renderer,&nextWorld,&tiles,true,now+540,.2f,16,corrected,adjusted));
    unsigned char words[0x290]={};
    for(const auto& w:stock_music_clock::kUpdateWords)std::memcpy(words+w.offset,&w.value,4);
    assert(stock_music_clock::matches(words));words[0x228]^=1;
    assert(!stock_music_clock::matches(words)&&!stock_music_clock::matches(nullptr));
    // A late frame can still target the original musical beat rather than
    // its delayed arrival. Chord notes share the same deadline.
    using stock_music_buffered::deadline;
    using stock_music_buffered::delayMs;
    const double regular=deadline(1100.,.084f,.1f,16);
    const double late=deadline(1125.,.109f,.1f,16);
    assert(std::abs(regular-late)<.001);
    assert(delayMs(regular,1100.)==180&&delayMs(late,1125.)==155);
    assert(delayMs(regular,1275.)==-1);
    Song s; std::string error; auto b=fixture(); assert(parse(b,s,error));
    assert(s.columnMs()==100 && s.columns[1].size()==2 && s.columns[2].size()==2);
    assert(s.columns[2][0].volume==70 && samplePath(s.columns[2][0])=="audio/notes/piano_1.wav");
    std::vector<int> seq; assert(timeline(s,seq)); assert((seq==std::vector<int>{0,1,2,3,0,1,2,3}));
    std::vector<Placement> p; assert(layout(s,8,0,10,28,p)); assert(!layout(s,8,0,10,14,p));
    Preview v; v.song=s; v.world=&s; v.sheets=true; assert(layout(s,0,0,10,28,v.placements)); v.staffWidth=10; assert(v.start(1000));
    int count=0; auto emit=[&](const std::vector<Note>& n){count+=n.size();};
    v.tick(1000,emit);v.tick(1099,emit);assert(count==0);v.tick(1100,emit);assert(count==2);
    v.sheets=false;v.tick(1200,emit);assert(count==4);v.tick(1800,emit);assert(v.playing&&v.activeColumn==0);v.tick(1900,emit);assert(count==6&&v.activeColumn==1);v.sheets=true;v.stop();assert(v.sheets&&!v.playing&&v.activeColumn==-1);
    // Tempo override preserves the current fractional column, without
    // restarting or repeating already emitted notes. Original BPM is intact.
    assert(v.start(2000)); count=0;v.tick(2000,emit);v.tick(2050,emit);
    assert(v.setBpm(100,2050)&&v.bpm()==100&&v.song.bpm==150);
    v.tick(2124,emit);assert(count==0);
    v.tick(2125,emit);assert(count==2&&v.activeColumn==1);
    assert(!v.setBpm(201,2125)&&v.bpm()==100);
    assert(v.setBpm(150,2125)&&v.bpmOverride==0);v.stop();
    std::vector<Placement> shifted;assert(layout(s,0,1,10,28,shifted));auto shiftedNotes=notesAt(shifted,1);assert(shiftedNotes.size()==2&&shiftedNotes[0].row==2&&shiftedNotes[0].type==1);assert(samplePath(shiftedNotes[0])=="audio/notes/piano_20.wav");
    Placement sheet{1,2,1,420,1,{}},rack{2,4,15,4632,2,{}};
    assert(!v.overlayWallpapers);
    assert(showWallpaper(sheet,0,0,false)&&showWallpaper(sheet,0,2,false));
    assert(!showWallpaper(sheet,424,0,false)&&showWallpaper(sheet,424,0,true));
    assert(!showWallpaper(sheet,420,0,false)&&!showWallpaper(sheet,420,0,true));
    assert(showWallpaper(rack,100,0,false)&&!showWallpaper(rack,0,4632,true));
    v.overlayWallpapers=true;
    v.checkWorld(nullptr);assert(!v.sheets&&!v.playing&&!v.overlayWallpapers&&v.placements.empty());
    for(size_t i=0;i<b.size()-9;++i){auto shortB=std::vector<uint8_t>(b.begin(),b.begin()+i);assert(!parse(shortB,s,error));}
    b[0]='X';assert(!parse(b,s,error));
    if(argc==2) {
        std::ifstream f(argv[1],std::ios::binary);assert(f);
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)),{});assert(parse(bytes,s,error));
        assert(s.bpm==150&&s.width==400&&s.cells.size()==164&&s.first==1&&s.last==290);
        size_t notes=0,chords=0,poly=0;for(auto& c:s.columns){notes+=c.size();chords+=c.size()>1;poly=std::max(poly,c.size());}
        assert(notes==163&&chords==37&&poly==4);assert(s.columns[13].size()==2);
        assert(timeline(s,seq)&&seq.size()==290); assert(layout(s,0,0,100,60,p));
        std::cout<<"Real fixture: 150 BPM, 100 ms/column, 163 notes, 37 chords, max polyphony 4\n";
    }
    std::cout<<"Music preview core checks passed\n";
}
