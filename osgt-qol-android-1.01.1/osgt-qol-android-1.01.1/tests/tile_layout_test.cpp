#include "game/tile_layout.hpp"
#include "game/music_library.hpp"
#include <cstdlib>

#include <cassert>
#include <iostream>
#include <fstream>
#include <iterator>

int main(int argc,char** argv) {
    using namespace tile_layout;
    Layout world;
    world.name="Layout fixture";
    world.width=4;
    world.height=3;
    world.cells.resize(12);
    world.cells[0]={83,2,static_cast<uint16_t>(facingLeft|backgroundAppearance),7,2,43,Display::Shelf,{12,13,0,900}};
    world.cells[1]={61,0,0,0,0,23,Display::Block,{222,0,0,0}};
    world.cells[2].foreground=1422;
    world.cells[3].foreground=2488;
    world.cells[4]={61,0,0,0,0,0,Display::Unavailable,{}};
    world.cells[5].extraTag=255;
    world.objects={{3,32,17},{2,4,99},{2,8,1}};
    const auto bytes=encode(world);

    Layout copy;
    assert(decode(bytes,copy));
    assert(copy.name=="Layout fixture" && copy.width==4 && copy.height==3);
    assert(copy.cells[0].items==world.cells[0].items && copy.cells[1].items[0]==222);
    assert(copy.cells[0].flags==world.cells[0].flags && copy.cells[0].visual==7 && copy.cells[0].backgroundVisual==2);
    assert(copy.cells[4].display==Display::Unavailable && copy.cells[5].extraTag==255);
    const auto found=objectsAt(copy.objects,2);
    assert(found.second-found.first==2 && found.first->item==4 && found.first->count==99);
    assert(objectsAt(copy.objects,4).first==copy.objects.end());

    auto unavailable=copy;
    unavailable.cells[1].background=65000;
    unavailable.cells[6].foreground=65000;
    const auto ignore=[](uint32_t){};
    assert(unavailableReferences(unavailable,[](uint32_t id){return id>=2000 ? -1 : 0;},ignore)==3);
    assert(unavailable.cells[1].background==65000 && unavailable.cells[6].foreground==65000);
    assert(unavailable.objects.back().item==32 && unavailable.cells[0].display==Display::Shelf);
    auto planted=copy.cells[0];
    planted.flags|=treeFlag;
    assert(!foregroundMatches(planted,copy.cells[0]));
    auto nativeTree=planted;
    nativeTree.flags&=~treeFlag;
    nativeTree.extraTag=4;
    assert(isTree(nativeTree) && foregroundMatches(planted,nativeTree));

    Layout crossVersion;
    crossVersion.name="Cross Version";
    crossVersion.width=5;
    crossVersion.height=1;
    crossVersion.cells.resize(5);
    crossVersion.cells[0]={101,198,treeFlag,4,0,4,Display::None,{}};
    crossVersion.cells[1]={103,0,treeFlag,4,0,4,Display::None,{}};
    crossVersion.cells[2]={105,0,treeFlag,4,0,4,Display::None,{}};
    crossVersion.cells[3]={2946,0,0,0,0,23,Display::Block,{65000,0,0,0}};
    crossVersion.cells[4]={107,0,treeFlag,4,0,4,Display::None,{}};
    crossVersion.hasIdentities=true;
    crossVersion.identities={
        {101,seedType,itemNameHash("New Seed")}, {103,seedType,itemNameHash("Dirt Seed")},
        {105,17,itemNameHash("Glitch")}, {198,18,itemNameHash("New Wallpaper")},
        {2946,displayBlockType,itemNameHash("Display Block")}
    };
    const auto v2=encode(crossVersion);
    Layout crossCopy;
    assert(v2[4]==2 && decode(v2,crossCopy) && crossCopy.hasIdentities);
    auto broken=v2;
    broken[broken.size()-identitySize]=198;
    broken[broken.size()-identitySize+1]=0;
    assert(!decode(broken,crossCopy));
    broken=v2;
    broken.pop_back();
    assert(!decode(broken,crossCopy));
    assert(unavailableReferences(crossCopy,[&crossCopy](uint32_t id) {
        int type=17;
        std::string name="Glitch";
        if (id==101 || id==103 || id==107) { type=seedType; name="Dirt Seed"; }
        if (id==198) { type=18; name="Flowery Wallpaper"; }
        if (id==2946) { type=displayBlockType; name="Display Block"; }
        return compatibleIdentity(crossCopy,id,type,name) ? type : -1;
    },ignore)==5);
    assert(crossCopy.cells[0].foreground==101 && crossCopy.cells[0].background==198);
    assert(isTree(crossCopy.cells[0]) && crossCopy.cells[0].extraTag==4 && crossCopy.cells[0].visual==4);
    assert(crossCopy.cells[3].items[0]==65000 && crossCopy.cells[3].display==Display::Block);

    // Source art keeps the actual IDs of new tiles and trees, even
    // when the destination catalog cannot resolve them.
    crossVersion.hasSourceArt=true;
    Sprite treeSprite{}, wallpaperSprite{};
    treeSprite.id=101; treeSprite.rgba[3]=255;
    wallpaperSprite.id=198; wallpaperSprite.rgba[0]=42;
    crossVersion.sprites={treeSprite,wallpaperSprite};
    const auto v3=encode(crossVersion);
    assert(v3[4]==4 && decode(v3,crossCopy) && crossCopy.hasSourceArt);
    auto legacy=v3;
    legacy[4]=3;
    Layout old;
    assert(decode(legacy,old) && old.legacySourceArt && !sourceSpriteUsable(old,101,true));
    assert(old.cells[3].items==crossCopy.cells[3].items);
    assert(findSprite(crossCopy,198)->rgba[0]==42);
    assert(unavailableReferences(crossCopy,[](uint32_t id) {
        return id==2946 ? displayBlockType : id==103 ? seedType : -1;
    },ignore)==3);
    assert(isTree(crossCopy.cells[0]) && crossCopy.cells[0].foreground==101);
    assert(crossCopy.cells[0].background==198);
    assert(crossCopy.cells[1].foreground==103 && isTree(crossCopy.cells[1]));
    assert(sourceSpriteUsable(crossCopy,101,true) && !sourceSpriteUsable(crossCopy,101,false));
    assert(crossCopy.cells[4].background==0 && crossCopy.cells[4].items[0]==0);
    broken=v3;
    broken[broken.size()-2-spriteBytes]=101;
    broken[broken.size()-1-spriteBytes]=0;
    assert(!decode(broken,crossCopy));
    broken=v3;
    broken.pop_back();
    assert(!decode(broken,crossCopy));
    crossVersion.sprites.clear();
    assert(decode(encode(crossVersion),crossCopy) && crossCopy.hasSourceArt && crossCopy.sprites.empty());

    Layout repeated;
    repeated.name="Repeated";
    repeated.width=3;
    repeated.height=3;
    const Cell terrain{2,14};
    const Cell display{2946,0,0,0,0,23,Display::Block,{1252,0,0,0}};
    const Cell shelf{4000,0,0,0,0,43,Display::Shelf,{1252,1252,0,1252}};
    repeated.cells={terrain,terrain,terrain,display,display,display,shelf,shelf,shelf};
    Layout repetitions;
    assert(decode(encode(repeated),repetitions));
    // A missing container ID must not hide its known displayed items.
    assert(unavailableReferences(repetitions,[](uint32_t id){return id==4000 || id==2946 ? -1 : 0;},ignore)==6);
    const Cell empty{};
    const Cell wrong{4,14};
    assert(placementMarker(empty,empty)==PlacementMarker::None);
    assert(placementMarker(empty,wrong)==PlacementMarker::Extra);
    assert(placementMarker(terrain,wrong)==PlacementMarker::Wrong);
    assert(placementMarker(terrain,empty)==PlacementMarker::None);
    assert(placementMarker(Cell{errorEmpty},Cell{4})==PlacementMarker::None);
    assert(placementMarker(Cell{2},wrong)==PlacementMarker::Wrong);
    for (size_t i=0;i<3;++i) {
        assert(!foregroundMatches(repetitions.cells[i],empty));
        assert(placementMarker(repetitions.cells[i],wrong)==PlacementMarker::Wrong);
        assert(repetitions.cells[i+3].items[0]==1252);
        assert(repetitions.cells[i+6].items==shelf.items);
        assert(!foregroundMatches(repetitions.cells[i+3],empty));
        assert(!foregroundMatches(repetitions.cells[i+6],empty));
    }

    repetitions.hasIdentities=true;
    repetitions.hasSourceArt=true;
    for (uint16_t id=1;id<=300;++id) {
        repetitions.identities.push_back({id,17,itemNameHash("Fixture")});
        Sprite sprite{};
        sprite.id=id;
        sprite.rgba[0]=id%255;
        repetitions.sprites.push_back(sprite);
    }
    Layout expanded;
    assert(decode(encode(repetitions),expanded));
    assert(expanded.sprites.size()==300 && findSprite(expanded,300)->rgba[0]==45);
    for (size_t i=0;i<3;++i)
        assert(sourceSpriteUsable(expanded,expanded.cells[i].foreground,false));

    // Wallpaper differences are drawn in the background render pass,
    // including positions where the live foreground stays in front.
    assert(shouldPreviewBackground(terrain,Cell{}));
    assert(shouldPreviewBackground(terrain,Cell{2,12}));
    assert(placementMarker(terrain,Cell{2,12})==PlacementMarker::Wrong);
    assert(!shouldPreviewBackground(terrain,Cell{0,14}));
    auto editedShelf=shelf;
    editedShelf.items[1]=1254;
    assert(displaySlotMatches(shelf,editedShelf,0));
    assert(!displaySlotMatches(shelf,editedShelf,1));

    char tmp[]="/tmp/gtile-presets-XXXXXX";
    assert(mkdtemp(tmp));
    const std::string folder=tmp;
    const auto first=music_library::path(folder,"preset.gtiles");
    const auto second=music_library::path(folder,"preset (2).gtiles");
    const auto song=music_library::path(folder,"preset.gmsf");
    std::ofstream(first).put('1');
    std::ofstream(second).put('2');
    std::ofstream(song).put('3');
    const auto link=music_library::path(folder,"link.gtiles");
    assert(symlink(second.c_str(),link.c_str())==0);
    assert(music_library::list(folder,".gtiles").size()==2);
    assert(!music_library::erase(folder,"../preset.gtiles",".gtiles"));
    assert(!music_library::erase(folder,"preset.gmsf",".gtiles"));
    assert(!music_library::erase(folder,"link.gtiles",".gtiles"));
    assert(music_library::erase(folder,"preset.gtiles",".gtiles"));
    assert(music_library::list(folder,".gtiles")==std::vector<std::string>{"preset (2).gtiles"});
    assert(music_library::list(folder)==std::vector<std::string>{"preset.gmsf"});
    assert(music_library::erase(folder,"preset (2).gtiles",".gtiles"));
    assert(music_library::list(folder,".gtiles").empty());
    assert(unlink(song.c_str())==0 && unlink(link.c_str())==0 && rmdir(folder.c_str())==0);

    // Equal linear indices in different atlas grids need not identify the
    // same pixels. Include different source worlds and reject grid, image,
    // and checksum mismatches independently.
    const NativeAtlas regular{100,200,16,16,32,32};
    const NativeAtlas wide{100,200,8,16,64,32};
    const NativeAtlas updated{100,201,16,16,32,32};
    const NativeAtlas replaced{101,200,16,16,32,32};
    assert(nativeBaseFrame(4,8,regular)==132);
    assert(nativeBaseFrame(4,8,wide)==68);
    assert(nativeBaseFrame(7,15,wide)==127);
    assert(nativeBaseFrame(8,15,wide)==invalidNativeFrame);
    assert(nativeBaseFrame(4,8,{})==invalidNativeFrame);
    assert(catalogCellFits(7,15,512,512,64,32) && !catalogCellFits(8,15,512,512,64,32));
    // The shelf's catalog cell still exists when another tile configures
    // the shared surface as a grid of 64px animations.
    const NativeAtlas doubled{100,200,8,8,64,64};
    assert(nativeBaseFrame(6,9,doubled)==invalidNativeFrame);
    assert(catalogCellFits(6,9,512,512));
    assert(!catalogCellFits(6,9,512,512,64,64));
    assert(nativeVariantFrame(4,8,2,0,regular,regular)==132);
    assert(nativeVariantFrame(4,8,2,37,regular,regular)==201);
    assert(nativeVariantFrame(4,8,5,37,regular,regular)==201);
    for (const auto storage : {3,7,8,10})
        assert(nativeVariantFrame(4,8,storage,3,regular,regular)==135);
    assert(nativeVariantFrame(0,0,3,0,regular,regular)==0);
    for (const auto storage : {0,1,4,6,9,11})
        assert(nativeVariantFrame(4,8,storage,3,regular,regular)==invalidNativeFrame);
    assert(nativeVariantFrame(4,8,2,37,regular,wide)==invalidNativeFrame);
    assert(nativeVariantFrame(4,8,2,37,regular,updated)==invalidNativeFrame);
    assert(nativeVariantFrame(4,8,2,37,regular,replaced)==invalidNativeFrame);
    assert(nativeVariantFrame(4,8,2,48,regular,regular)==invalidNativeFrame);
    assert(nativeVariantFrame(4,8,2,unsetVisual,regular,regular)==invalidNativeFrame);
    assert(nativeVariantFrame(15,8,2,1,regular,regular)==invalidNativeFrame);
    assert(nativeVariantFrame(4,15,2,8,regular,regular)==invalidNativeFrame);
    assert(catalogTextureName("game/catalog_foo.rttex")=="catalog_foo.rttex");
    assert(catalogTextureName("actual_block-2.rttex")=="actual_block-2.rttex");
    assert(catalogTextureName("../bad.rttex").empty());
    assert(catalogTextureName("game/subdir/bad.rttex").empty());
    assert(useCapturedTileFrame(17,0,0));
    assert(!useCapturedTileFrame(2,0,0) && !useCapturedTileFrame(13,0,0));
    assert(!useCapturedTileFrame(27,0,0) && !useCapturedTileFrame(17,43,0));
    assert(!useCapturedTileFrame(17,0,19));
    assert(catalogCellFits(15,15,512,512) && !catalogCellFits(16,15,512,512));
    assert(catalogCellFits(31,31,1024,1024) && !catalogCellFits(31,32,1024,1024));
    assert(paintTint(0,0x88)==0xffffff88u);
    assert(paintTint(0x2000,0x88)==0x3c3cff88u);
    assert(paintTint(paintFlags,0x88)==0x3c3c3c88u);

    auto native=world;
    native.hasIdentities=true;
    native.nativeVisuals=true;
    native.identities={{2,17,itemNameHash("Fixture"),regular},{83,displayShelfType,itemNameHash("Fixture"),wide}};
    constexpr uint16_t musicSheet=420;
    native.cells[6].foreground=2;
    native.cells[6].background=musicSheet;
    native.cells[7].background=musicSheet;
    native.identities.push_back({musicSheet,28,itemNameHash("Music sheet"),regular});
    auto nativeBytes=encode(native);
    Layout nativeCopy;
    assert(nativeBytes[4]==5 && decode(nativeBytes,nativeCopy));
    assert(nativeCopy.nativeVisuals && !nativeCopy.hasSourceArt);
    assert(findIdentity(nativeCopy,2)->atlas==regular && findIdentity(nativeCopy,83)->atlas==wide);
    assert(nativeCopy.cells[0].items==world.cells[0].items && nativeCopy.cells[0].visual==world.cells[0].visual);
    assert(nativeCopy.cells[0].backgroundVisual==world.cells[0].backgroundVisual);
    assert(nativeCopy.cells[6].foreground==2 && nativeCopy.cells[6].background==musicSheet);
    assert(nativeCopy.cells[7].background==musicSheet);
    nativeBytes.pop_back();
    assert(!decode(nativeBytes,nativeCopy));

    auto actual=copy.cells[0];
    assert(foregroundMatches(copy.cells[0],actual) && backgroundMatches(copy.cells[0],actual));
    actual.items[3]=23;
    assert(!foregroundMatches(copy.cells[0],actual) && backgroundMatches(copy.cells[0],actual));
    actual=copy.cells[0];
    actual.flags^=facingLeft;
    assert(!foregroundMatches(copy.cells[0],actual));
    actual=copy.cells[0];
    actual.flags^=backgroundAppearance;
    assert(foregroundMatches(copy.cells[0],actual) && !backgroundMatches(copy.cells[0],actual));
    actual=copy.cells[0];
    actual.foreground=0;
    assert(!foregroundMatches(copy.cells[0],actual) && backgroundMatches(copy.cells[0],actual));
    actual=copy.cells[0];
    actual.background=77;
    assert(foregroundMatches(copy.cells[0],actual) && !backgroundMatches(copy.cells[0],actual));

    auto bad=bytes;
    bad.pop_back();
    assert(!decode(bad,copy) && copy.name=="Layout fixture");
    bad=bytes;
    bad[4]=2;
    assert(!decode(bad,copy));
    bad=bytes;
    bad[6]=0; bad[7]=2;
    assert(!decode(bad,copy));
    bad=bytes;
    bad[headerSize]='/';
    assert(!decode(bad,copy));
    bad=bytes;
    bad[headerSize+world.name.size()+11]=4;
    assert(!decode(bad,copy));
    world.objects.push_back({4,42,3});
    assert(!decode(encode(world),copy));
    assert(safeName("../name|")=="___name_");

    Layout largest;
    largest.name=std::string(maxName,'X');
    largest.width=largest.height=256;
    largest.cells.resize(256*256);
    largest.cells.back().foreground=2488;
    for(size_t i=0;i<maxObjects;++i)largest.objects.push_back({65535,18,200});
    assert(encode(largest).size()==maxFileV1);
    assert(decode(encode(largest),copy) && copy.cells.size()==65536 && copy.objects.size()==maxObjects);
    if(argc==2) {
        std::ifstream file(argv[1],std::ios::binary);
        const std::vector<uint8_t> generated{std::istreambuf_iterator<char>(file),{}};
        assert(decode(generated,copy) && copy.name=="GENERATED" && copy.width==3 && copy.height==2);
        assert(copy.cells[1].flags==treeFlag && copy.cells[1].visual==unsetVisual);
        assert(copy.cells[3].items[3]==19 && copy.objects.size()==1 && copy.objects[0].count==99);
    }
    std::cout<<"Tile layout export and overlay matching checks passed\n";
}
