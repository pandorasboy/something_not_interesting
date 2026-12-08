#include "game/music_preview.hpp"
#include "game/stock_music_403.hpp"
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
    using stock_music_403::correctedAccumulator;
    assert(std::abs(correctedAccumulator(.030f,.1f,20,10.)-.020f)<.00001f);
    assert(std::abs(correctedAccumulator(.030f,.1f,20,50.)-.060f)<.00001f);
    assert(correctedAccumulator(.030f,.1f,20,500.)==.030f);
    // Test that the effective accumulated time follows actual elapsed time,
    // even when the game delta uses a moving average.
    float acc=0;double total=0;
    for(int i=0;i<60;++i) {
        const double elapsed=(i%3==0)?28.:10.;
        acc=correctedAccumulator(acc,.1f,16,elapsed)+.016f;
        total+=elapsed*.001;
    }
    assert(std::abs(acc-total)<.00001);
    stock_music_403::PathCache paths;int resolves=0;
    auto resolver=[&]{++resolves;return std::string("resolved");};
    assert(stock_music_403::isSheetNote("audio/notes/piano_20.wav"));
    assert(!stock_music_403::isSheetNote("audio/punch.wav"));
    assert(paths.get("audio/notes/piano_20.wav",100.,resolver)=="resolved");
    assert(paths.get("audio/notes/piano_20.wav",200.,resolver)=="resolved"&&resolves==1);
    assert(paths.get("audio/notes/piano_20.wav",30100.,resolver)=="resolved"&&resolves==2);
    paths.clear();paths.get("audio/notes/piano_20.wav",30101.,resolver);assert(resolves==3);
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
