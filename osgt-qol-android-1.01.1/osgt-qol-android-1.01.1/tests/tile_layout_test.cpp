#include "game/tile_layout.hpp"

#include <cassert>
#include <iostream>
#include <fstream>
#include <iterator>

int main(int argc,char** argv) {
    using namespace tile_layout;
    Layout world;
    world.name="TRADE";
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
    assert(copy.name=="TRADE" && copy.width==4 && copy.height==3);
    assert(copy.cells[0].items==world.cells[0].items && copy.cells[1].items[0]==222);
    assert(copy.cells[0].flags==world.cells[0].flags && copy.cells[0].visual==7 && copy.cells[0].backgroundVisual==2);
    assert(copy.cells[4].display==Display::Unavailable && copy.cells[5].extraTag==255);
    const auto found=objectsAt(copy.objects,2);
    assert(found.second-found.first==2 && found.first->item==4 && found.first->count==99);
    assert(objectsAt(copy.objects,4).first==copy.objects.end());

    auto masked=copy;
    masked.cells[1].background=65000;
    masked.cells[6].foreground=65000;
    assert(maskUnavailable(masked,[](uint32_t id){return id>=2000 ? -1 : id==83 ? displayShelfType : id==61 ? displayBlockType : 0;})==3);
    assert(masked.cells[1].background==errorEmpty && masked.cells[6].foreground==errorEmpty);
    assert(masked.objects.back().item==32 && masked.cells[0].display==Display::Shelf);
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
    assert(maskUnavailable(crossCopy,[&crossCopy](uint32_t id) {
        int type=17;
        std::string name="Glitch";
        if (id==101 || id==103 || id==107) { type=seedType; name="Dirt Seed"; }
        if (id==198) { type=18; name="Flowery Wallpaper"; }
        if (id==2946) { type=displayBlockType; name="Display Block"; }
        return compatibleIdentity(crossCopy,id,type,name) ? type : -1;
    })==5);
    assert(crossCopy.cells[0].foreground==errorEmpty && crossCopy.cells[0].background==errorEmpty);
    assert(!isTree(crossCopy.cells[0]) && crossCopy.cells[0].extraTag==0 && crossCopy.cells[0].visual==unsetVisual);
    assert(isTree(crossCopy.cells[1]));
    assert(crossCopy.cells[2].foreground==errorEmpty && !isTree(crossCopy.cells[2]));
    assert(crossCopy.cells[3].items[0]==errorEmpty && crossCopy.cells[3].display==Display::Block);
    assert(crossCopy.cells[4].foreground==errorEmpty);

    // Source art keeps the actual IDs of new tiles and trees, even
    // when the destination catalog cannot resolve them.
    crossVersion.hasSourceArt=true;
    Sprite treeSprite{}, wallpaperSprite{};
    treeSprite.id=101; treeSprite.rgba[3]=255;
    wallpaperSprite.id=198; wallpaperSprite.rgba[0]=42;
    crossVersion.sprites={treeSprite,wallpaperSprite};
    const auto v3=encode(crossVersion);
    assert(v3[4]==3 && decode(v3,crossCopy) && crossCopy.hasSourceArt);
    assert(findSprite(crossCopy,198)->rgba[0]==42);
    assert(maskUnavailable(crossCopy,[](uint32_t id) {
        return id==2946 ? displayBlockType : id==103 ? seedType : -1;
    })==4);
    assert(isTree(crossCopy.cells[0]) && crossCopy.cells[0].foreground==101);
    assert(crossCopy.cells[0].background==198);
    assert(crossCopy.cells[1].foreground==errorEmpty && !isTree(crossCopy.cells[1]));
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
    assert(!decode(bad,copy) && copy.name=="TRADE");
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
