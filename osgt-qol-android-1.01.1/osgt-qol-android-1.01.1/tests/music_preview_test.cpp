#include "game/music_library.hpp"
#include "game/music_export.hpp"
#include "game/stock_note_paths.hpp"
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
    std::vector<music_export::Tile> tiles(width*height);
    const auto readTile=[&](int x,int y){return tiles[y*width+x];};
    std::vector<uint8_t> bytes;
    std::string error;
    music_export::RackCounts racks;
    tiles[1].background=4632; // Rack settings come from a real foreground rack.
    assert(!music_export::hasSheets(width,height,readTile));
    assert(!music_export::encode(width,height,100,readTile,bytes,error,racks) && bytes.empty());

    tiles[2].background=itemId(12);
    tiles[13*width+3].background=itemId(2);
    tiles[14*width+2].background=itemId(13);
    tiles[15*width+1].background=itemId(7);
    tiles[15*width+3].background=9999;
    assert(music_export::hasSheets(width,height,readTile));
    assert(music_export::encode(width,height,music_export::tempo(.1f),readTile,bytes,error,racks));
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
    const auto lastTile=[](int x,int y){return music_export::Tile{x==255&&y==255 ? itemId(1) : 0};};
    assert(music_export::hasSheets(256,256,lastTile));
    assert(!music_export::encode(256,256,100,lastTile,bytes,error,racks));
    assert(bytes.empty() && error=="World sheet exceeds the GMSF column limit");
    assert(!music_export::hasSheets(0,16,readTile));
}

static void rackExportTest() {
    const int width=4,height=16;
    std::vector<music_export::Tile> tiles(width*height);
    const auto readTile=[&](int x,int y){return tiles[y*width+x];};
    const std::string full="PB- Bb# Sgb DG- Tc#";
    const std::string single="FAb";
    const std::string unknown="XG-";
    const std::string empty;
    music_export::RackCounts racks;
    std::vector<uint8_t> bytes;
    std::string error;

    tiles[0]={0,true};
    tiles[1]={0,true,&empty,0};
    tiles[2]={0,true,&unknown,60};
    assert(!music_export::hasSheets(width,height,readTile));
    assert(!music_export::encode(width,height,120,readTile,bytes,error,racks));
    assert(racks.exported==0 && racks.unavailable==2 && racks.unsupported==1);

    tiles[15*width+2]={0,true,&full,65};
    assert(music_export::hasSheets(width,height,readTile));
    assert(music_export::encode(width,height,120,readTile,bytes,error,racks));
    Song song;
    assert(parse(bytes,song,error));
    assert(song.bpm==120 && song.first==6 && song.last==6 && song.cells.size()==1);
    const auto& cell=song.cells.front();
    assert(cell.x==6 && cell.row==1 && cell.type==15 && cell.rack.volume==65);
    const int types[]={1,5,11,7,33},rows[]={0,7,9,2,13};
    for(size_t i=0;i<cell.rack.slots.size();++i) {
        assert(cell.rack.slots[i].type==types[i] && cell.rack.slots[i].row==rows[i]);
    }

    tiles[0]={itemId(8),true,&single,0};
    tiles[3]={itemId(1),true,&full,65};
    tiles[width]={itemId(12),true,&full,65};
    tiles[width+1]={itemId(13),false};
    assert(music_export::encode(width,height,120,readTile,bytes,error,racks));
    assert(racks.exported==2 && racks.unavailable==1 && racks.unsupported==1 && racks.overlaps==2);
    assert(parse(bytes,song,error));
    assert(song.cells.size()==5 && song.cells[0].type==15 && song.cells[0].rack.volume==0);
    assert(song.cells[0].rack.slots[0].type==18 && song.cells[0].rack.slots[0].row==1);
    assert(song.cells[1].type==1 && song.cells[2].type==12 && song.cells[3].type==13);

    music_export::RackBytes decoded{};
    assert(!music_export::decodeRack("PB-PB-PB-PB-PB-PB-",100,decoded));
    assert(!music_export::decodeRack("DA#",100,decoded));
    assert(!music_export::decodeRack("PB",100,decoded));
    assert(!music_export::decodeRack("PB-",101,decoded));
    assert(!music_export::decodeRack("PB-",-1,decoded));
    assert(!music_export::decodeRack(std::string(65,' '),50,decoded));
    assert(music_export::decodeRack("  VB-  LB-  EB-  GB-  FB-  ",100,decoded));
    assert((decoded==music_export::RackBytes{23,0,26,0,29,0,20,0,16,0,100}));
}

static void stockNotePathTest() {
    stock_music::NotePaths cache;
    int firstWorld=1,secondWorld=2;
    unsigned nativeLookups=0;
    bool reused=false;
    auto dispatch=[&](const std::string& filename) {
        return cache.resolve(filename,[&] {
            ++nativeLookups;
            return "/sample-cache/"+filename;
        },reused);
    };

    // Eight dense columns, twelve notes a column. Repeat the passage after
    // changing the column interval. A cached path must resolve to the same
    // file and preserve each dispatch in order.
    using Event=std::pair<int,std::string>;
    auto play=[&] {
        std::vector<Event> events;
        int time=0;
        for (int pass=0;pass<4;++pass)
            for (int column=0;column<8;++column) {
                for (int row=0;row<12;++row)
                    events.emplace_back(time,dispatch(samplePath({column%2?4:1,row,100})));
                time+=pass<2?100:150;
            }
        return events;
    };

    const auto baseline=play();
    assert(baseline.size()==384 && nativeLookups==384 && !reused);
    cache.setWorld(&firstWorld);
    nativeLookups=0;
    assert(play()==baseline && nativeLookups==24);
    nativeLookups=0;
    assert(play()==baseline && nativeLookups==0);
    cache.setWorld(&secondWorld);
    assert(play()==baseline && nativeLookups==24);
    cache.reset();
    assert(play()==baseline && nativeLookups==48);
    cache.setWorld(nullptr);
    dispatch("audio/notes/piano_1.wav");
    assert(!reused && nativeLookups==49);
    cache.setWorld(&firstWorld);
    dispatch("audio/other.wav");
    dispatch("audio/notes/../outside.wav");
    assert(!reused && nativeLookups==51);
    unsigned emptyLookups=0;
    for (int attempt=0;attempt<2;++attempt) {
        assert(cache.resolve("audio/notes/piano_1.wav",[&] {
            ++emptyLookups;
            return std::string();
        },reused).empty());
        assert(!reused);
    }
    assert(emptyLookups==2);
    std::cout<<"Stock note path fixture: 384 dispatches, 384 native lookups off, 24 cold and 0 warm on\n";
}

int main(int argc,char** argv) {
    stockNotePathTest();
    exportTest();
    rackExportTest();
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
