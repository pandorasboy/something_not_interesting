#include "game/music_library.hpp"
#include "game/music_export.hpp"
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
static void libraryTest(const std::vector<uint8_t>& bytes) {
    char temp[]="/tmp/qol-music-XXXXXX";
    assert(mkdtemp(temp));
    const std::string root=temp,dir=root+"/imported";
    assert(mkdir(dir.c_str(),0700)==0);
    const auto write=[&](const std::string& path) {
        std::ofstream output(path,std::ios::binary);
        assert(output.write(reinterpret_cast<const char*>(bytes.data()),bytes.size()));
    };
    write(root+"/bundled.GMSF");
    write(dir+"/Song.GMSF");
    write(dir+"/Second.gmsf");
    assert(symlink("../bundled.GMSF",(dir+"/external.gmsf").c_str())==0);
    assert((music_library::list(dir)==std::vector<std::string>{"Second.gmsf","Song.GMSF"}));
    Song song;
    std::string error;
    assert(music_library::load(dir,"Song.GMSF",song,error)&&song.bpm==150);
    assert(!music_library::erase(dir,"../bundled.GMSF"));
    assert(!music_library::erase(dir,"external.gmsf"));
    assert(music_library::erase(dir,"Song.GMSF"));
    assert(!music_library::load(dir,"Song.GMSF",song,error));
    assert((music_library::list(dir)==std::vector<std::string>{"Second.gmsf"}));
    assert(music_library::erase(dir,"Second.gmsf"));
    assert(music_library::list(dir).empty());
    assert(access((root+"/bundled.GMSF").c_str(),F_OK)==0);
    assert(unlink((dir+"/external.gmsf").c_str())==0);
    assert(unlink((root+"/bundled.GMSF").c_str())==0);
    assert(rmdir(dir.c_str())==0 && rmdir(root.c_str())==0);
}

static void exportTest() {
    const int width=4,height=16;
    std::vector<uint16_t> tiles(width*height,0);
    const auto background=[&](int x,int y){return tiles[y*width+x];};
    std::vector<uint8_t> bytes;
    std::string error;
    tiles[1]=4632; // A rack is never exported, even in the background slot.
    assert(!music_export::hasSheets(width,height,background));
    assert(!music_export::encode(width,height,100,background,bytes,error) && bytes.empty());

    tiles[2]=itemId(12);
    tiles[13*width+3]=itemId(2);
    tiles[14*width+2]=itemId(13);
    tiles[15*width+1]=itemId(7);
    tiles[15*width+3]=9999;
    assert(music_export::hasSheets(width,height,background));
    assert(music_export::encode(width,height,music_export::tempo(.1f),background,bytes,error));
    Song result;
    assert(parse(bytes,result,error));
    assert(result.bpm==150 && result.width==7 && result.first==2 && result.last==6);
    assert(result.cells.size()==4);
    assert(result.cells[0].type==12 && result.cells[0].x==2 && result.cells[0].row==0);
    assert(result.cells[1].type==13 && result.cells[1].x==6 && result.cells[1].row==0);
    assert(result.cells[2].type==7 && result.cells[2].x==5 && result.cells[2].row==1);
    assert(result.cells[3].type==2 && result.cells[3].x==3 && result.cells[3].row==13);
    std::vector<int> order;
    assert(timeline(result,order));
    assert((order==std::vector<int>{2,3,4,5,6,2,3,4,5,6}));

    assert(music_export::tempo(.15f)==100 && music_export::tempo(0.f)==100);
    const auto lastTile=[](int x,int y){return x==255&&y==255 ? itemId(1) : 0;};
    assert(music_export::hasSheets(256,256,lastTile));
    assert(!music_export::encode(256,256,100,lastTile,bytes,error));
    assert(bytes.empty() && error=="World sheet exceeds the GMSF column limit");
    assert(!music_export::hasSheets(0,16,background));
}

int main(int argc,char** argv) {
    exportTest();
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
    const int rackCell=v.wrenchTarget(&s,32,65,129,0,0);
    assert(rackCell>=0 && v.song.cells[rackCell].type==15);
    assert(v.wrenchTarget(&s,32,65,129,4632,0)==-1);
    assert(v.wrenchTarget(&s,18,65,129,0,0)==-1);
    assert(v.wrenchTarget(&s,9638,96,0,0,0)>=0);
    assert(v.wrenchTarget(&s,9638,96,0,0,4642)==-1);
    auto config=v.song.cells[rackCell].rack;
    assert(config.slots[0].type==1 && config.slots[0].row==13 && config.volume==70);
    assert(v.start(3000));
    config.slots[3]={6,9};
    config.volume=42;
    assert(v.editRack(rackCell,config) && v.noteColumns[2].size()==3);
    assert(v.noteColumns[2].back().type==6 && v.noteColumns[2].back().volume==42);
    assert(s.columns[2].size()==2 && s.columns[2][0].volume==70);
    config.slots[3].type=12;
    assert(!v.editRack(rackCell,config));
    libraryTest(b);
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
