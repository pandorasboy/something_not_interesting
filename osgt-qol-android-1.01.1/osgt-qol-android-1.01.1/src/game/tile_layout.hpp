#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include <utility>
#include <tuple>

namespace tile_layout {
constexpr size_t headerSize = 16;
constexpr size_t cellSize = 28;
constexpr size_t maxName = 64;
constexpr size_t maxObjects = 16384;
constexpr size_t objectSize = 8;
constexpr size_t maxFileV1 = headerSize + maxName + cellSize * 256 * 256 + maxObjects * objectSize;
constexpr uint16_t facingLeft = 0x20;
constexpr uint16_t treeFlag = 0x10;
constexpr uint16_t foregroundAppearance = 0xe060;
constexpr uint16_t unsetVisual = 0xffff;
constexpr uint16_t errorEmpty = 0xffff;
constexpr uint16_t backgroundAppearance = 0x0100;
constexpr size_t maxIdentities = errorEmpty - 1;
constexpr size_t identitySize = 8;
constexpr size_t nativeIdentitySize = identitySize + 16;
constexpr uint16_t paintFlags = 0xe000;
constexpr uint16_t toggled = 0x40;
constexpr size_t maxFileV2 = maxFileV1 + 4 + maxIdentities * identitySize;
constexpr size_t spriteEdge = 32;
constexpr size_t spriteBytes = spriteEdge * spriteEdge * 4;
constexpr size_t maxSprites = 1024;
constexpr size_t maxFile = maxFileV2 + 2 + maxSprites * (2 + spriteBytes);
constexpr uint16_t seedType = 19, displayBlockType = 61, displayShelfType = 83;


enum class Display : uint8_t { None, Block, Shelf, Unavailable };

struct Cell {
    uint16_t foreground = 0, background = 0;
    uint16_t flags = 0, visual = 0, backgroundVisual = 0;
    uint8_t extraTag = 0;
    Display display = Display::None;
    std::array<uint32_t, 4> items{};
};

struct DisplayObject {
    uint32_t cell;
    uint16_t item, count;

    bool operator<(const DisplayObject& other) const {
        return std::tie(cell,item,count)<std::tie(other.cell,other.item,other.count);
    }
};

constexpr bool displayBox(uint16_t id) { return id==1422 || id==2488; }

inline auto objectsAt(const std::vector<DisplayObject>& objects,uint32_t cell) {
    return std::make_pair(std::lower_bound(objects.begin(),objects.end(),DisplayObject{cell,0,0}),
                          std::lower_bound(objects.begin(),objects.end(),DisplayObject{cell+1,0,0}));
}

struct NativeAtlas {
    uint32_t filenameHash = 0;
    uint32_t fileChecksum = 0;
    uint16_t columns = 0, rows = 0;
    uint16_t frameWidth = 0, frameHeight = 0;

    bool valid() const {
        return columns && rows && frameWidth && frameHeight;
    }
    bool operator==(const NativeAtlas& other) const {
        return std::tie(filenameHash,fileChecksum,columns,rows,frameWidth,frameHeight)==
               std::tie(other.filenameHash,other.fileChecksum,other.columns,other.rows,other.frameWidth,other.frameHeight);
    }
};

struct ItemIdentity {
    uint16_t id, type;
    uint32_t nameHash;
    NativeAtlas atlas{};
};

constexpr uint32_t invalidNativeFrame = 0xffffffffu;

inline uint32_t nativeBaseFrame(uint8_t x,uint8_t y,const NativeAtlas& atlas) {
    if (!atlas.valid() || x>=atlas.columns || y>=atlas.rows) return invalidNativeFrame;
    return static_cast<uint32_t>(y)*atlas.columns+x;
}

inline uint32_t nativeVariantFrame(uint8_t baseX,uint8_t baseY,uint32_t storage,
                                   uint16_t variant,const NativeAtlas& source,
                                   const NativeAtlas& live) {
    // v5 stores ChooseVisual's relative selector. PickVisualOnTheFly
    // applies it at the catalog origin using the item's storage mode.
    if (variant==unsetVisual || !source.valid() || !(source==live) ||
        baseX>=live.columns || baseY>=live.rows) return invalidNativeFrame;

    uint32_t x=baseX,y=baseY;
    switch (storage) {
    case 2:
    case 5:
        x+=variant%8;
        y+=variant/8;
        break;
    case 3:
    case 7:
    case 8:
    case 10:
        x+=variant;
        break;
    default:
        // Modes with runtime state, random variants, or no saved selector
        // use the catalog artwork in the preview.
        return invalidNativeFrame;
    }
    if (variant>=48 || x>=live.columns || y>=live.rows) return invalidNativeFrame;
    return y*live.columns+x;
}

inline bool useCapturedTileFrame(uint16_t type,uint8_t extraTag,int effect) {
    // The world renderer can composite these stateful tiles from other
    // frames or layers. Their catalog cell is the standalone preview.
    constexpr uint16_t userDoor=2,mainDoor=13,checkpoint=27;
    return !extraTag && !effect && type!=userDoor && type!=mainDoor && type!=checkpoint;
}

inline bool catalogCellFits(uint8_t x,uint8_t y,int width,int height,int cellWidth=32,int cellHeight=32) {
    return (static_cast<int>(x)+1)*cellWidth<=width && (static_cast<int>(y)+1)*cellHeight<=height;
}

inline uint32_t paintTint(uint16_t flags,uint8_t alpha) {
    const auto paint=flags&paintFlags;
    if (!paint)return 0xffffff00u|alpha;
    if (paint==paintFlags)return 0x3c3c3c00u|alpha;
    return (paint&0x8000?0xff000000u:0x3c000000u) |
           (paint&0x4000?0x00ff0000u:0x003c0000u) |
           (paint&0x2000?0x0000ff00u:0x00003c00u) | alpha;
}

inline uint32_t itemNameHash(const std::string& name,uint32_t hash=2166136261u) {
    for (unsigned char c : name) hash = (hash ^ c) * 16777619u;
    return hash;
}

struct Sprite {
    uint16_t id;
    std::array<uint8_t, spriteBytes> rgba;
};

struct Layout {
    std::string name;
    int width = 0, height = 0;
    std::vector<Cell> cells;
    std::vector<DisplayObject> objects;
    bool hasIdentities = false;
    std::vector<ItemIdentity> identities;
    bool hasSourceArt = false;
    bool legacySourceArt = false;
    bool nativeVisuals = false;
    std::vector<Sprite> sprites;
};

inline const ItemIdentity* findIdentity(const Layout& layout,uint16_t id) {
    const auto found=std::lower_bound(layout.identities.begin(),layout.identities.end(),id,
        [](const ItemIdentity& item,uint16_t value) {return item.id<value;});
    return found!=layout.identities.end() && found->id==id ? &*found : nullptr;
}

inline bool validSize(int w, int h) { return w > 0 && h > 0 && w <= 256 && h <= 256; }

inline bool nameCharacter(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ';
}

inline std::string safeName(std::string name) {
    name.resize(std::min(name.size(), maxName));
    for (auto& c : name) if (!nameCharacter(c)) c = '_';
    return name.empty() ? "World" : name;
}

inline std::vector<uint8_t> encode(const Layout& layout) {
    if (!validSize(layout.width, layout.height) ||
        layout.cells.size() != static_cast<size_t>(layout.width) * layout.height ||
        layout.objects.size()>maxObjects) return {};
    if (layout.identities.size() > maxIdentities || (!layout.hasIdentities && !layout.identities.empty()))
        return {};
    if (layout.sprites.size() > maxSprites || (layout.hasSourceArt && !layout.hasIdentities) ||
        (!layout.hasSourceArt && !layout.sprites.empty()))
        return {};
    if (layout.nativeVisuals && (!layout.hasIdentities || layout.hasSourceArt)) return {};
    const auto name = safeName(layout.name);
    const uint8_t version=layout.nativeVisuals ? 5 : layout.hasSourceArt ? (layout.legacySourceArt ? 3 : 4) :
        layout.hasIdentities ? 2 : 1;
    std::vector<uint8_t> bytes{'G','T','I','L',version,0};
    bytes.reserve(headerSize + name.size() + cellSize * layout.cells.size() + objectSize * layout.objects.size());
    auto put = [&](uint32_t value, int size) {
        for (int i=0; i<size; ++i) {
            bytes.push_back(static_cast<uint8_t>(value));
            value >>= 8;
        }
    };
    put(layout.width,2); put(layout.height,2); put(name.size(),2);
    put(layout.objects.size(),4);
    bytes.insert(bytes.end(),name.begin(),name.end());
    for (const auto& t : layout.cells) {
        put(t.foreground,2); put(t.background,2); put(t.flags,2);
        put(t.visual,2); put(t.backgroundVisual,2); put(t.extraTag,1);
        put(static_cast<uint8_t>(t.display),1);
        for (const auto item : t.items) put(item,4);
    }
    for (const auto& object:layout.objects) {
        put(object.cell,4); put(object.item,2); put(object.count,2);
    }
    if (layout.hasIdentities) {
        put(layout.identities.size(),4);
        uint16_t previous=0;
        for (const auto& item : layout.identities) {
            if (item.id<=previous || item.id==errorEmpty) return {};
            put(item.id,2); put(item.type,2); put(item.nameHash,4);
            if (layout.nativeVisuals) {
                put(item.atlas.filenameHash,4); put(item.atlas.fileChecksum,4);
                put(item.atlas.columns,2); put(item.atlas.rows,2);
                put(item.atlas.frameWidth,2); put(item.atlas.frameHeight,2);
            }
            previous=item.id;
        }
    }
    if (layout.hasSourceArt) {
        put(layout.sprites.size(),2);
        uint16_t previous=0;
        for (const auto& sprite : layout.sprites) {
            if (sprite.id<=previous || !findIdentity(layout,sprite.id)) return {};
            put(sprite.id,2);
            bytes.insert(bytes.end(),sprite.rgba.begin(),sprite.rgba.end());
            previous=sprite.id;
        }
    }
    return bytes;
}

inline bool decode(const std::vector<uint8_t>& bytes, Layout& layout) {
    constexpr std::array<uint8_t,4> signature{{'G','T','I','L'}};
    if (bytes.size()<headerSize || bytes.size()>maxFile ||
        !std::equal(signature.begin(),signature.end(),bytes.begin()) ||
        (bytes[4]<1 || bytes[4]>5) || bytes[5]!=0) return false;
    size_t pos=6;
    auto get = [&](int size) {
        uint32_t value=0;
        for (int i=0; i<size; ++i) value |= static_cast<uint32_t>(bytes[pos++]) << (8*i);
        return value;
    };
    Layout result;
    const bool hasSprites=result.hasSourceArt=bytes[4]==3 || bytes[4]==4;
    result.nativeVisuals=bytes[4]==5;
    result.legacySourceArt=bytes[4]==3;
    result.hasIdentities=bytes[4]>=2;
    result.width=get(2); result.height=get(2);
    const auto nameSize=get(2),objectCount=get(4);
    if (!validSize(result.width,result.height) || !nameSize || nameSize>maxName || objectCount>maxObjects)
        return false;
    const auto count=static_cast<size_t>(result.width)*result.height;
    const auto fileSizeV1=headerSize+nameSize+count*cellSize+objectCount*objectSize;
    if (result.hasIdentities ? bytes.size()<fileSizeV1+4 : bytes.size()!=fileSizeV1) return false;
    result.name.assign(bytes.begin()+pos,bytes.begin()+pos+nameSize);
    if (!std::all_of(result.name.begin(),result.name.end(),nameCharacter)) return false;
    pos+=nameSize;
    result.cells.resize(count);
    for (auto& t : result.cells) {
        t.foreground=get(2); t.background=get(2); t.flags=get(2);
        t.visual=get(2); t.backgroundVisual=get(2); t.extraTag=get(1);
        const auto display=get(1);
        if (display>static_cast<uint8_t>(Display::Unavailable)) return false;
        t.display=static_cast<Display>(display);
        for (auto& item : t.items) item=get(4);
        if (t.display==Display::Block) {
            if (!t.foreground || t.items[1] || t.items[2] || t.items[3]) return false;
        } else if (t.display==Display::Shelf) {
            if (!t.foreground) return false;
        } else if (t.items!=std::array<uint32_t,4>{}) return false;
    }
    result.objects.reserve(objectCount);
    for (size_t i=0;i<objectCount;++i) {
        const auto index=get(4);
        const auto item=static_cast<uint16_t>(get(2)),quantity=static_cast<uint16_t>(get(2));
        if (index>=result.cells.size() || !displayBox(result.cells[index].foreground) || !item || !quantity)
            return false;
        result.objects.push_back({index,item,quantity});
    }
    std::sort(result.objects.begin(),result.objects.end());
    if (result.hasIdentities) {
        const auto identityCount=get(4);
        if (identityCount>maxIdentities) return false;
        const auto identityEnd=pos+identityCount*(result.nativeVisuals?nativeIdentitySize:identitySize);
        if (hasSprites ? bytes.size()<identityEnd+2 : bytes.size()!=identityEnd) return false;
        result.identities.reserve(identityCount);
        uint16_t previous=0;
        for (uint32_t i=0; i<identityCount; ++i) {
            const auto id=static_cast<uint16_t>(get(2)),type=static_cast<uint16_t>(get(2));
            const auto hash=get(4);
            if (id<=previous || id==errorEmpty) return false;
            ItemIdentity identity{id,type,hash};
            if (result.nativeVisuals) {
                identity.atlas.filenameHash=get(4);
                identity.atlas.fileChecksum=get(4);
                identity.atlas.columns=get(2); identity.atlas.rows=get(2);
                identity.atlas.frameWidth=get(2); identity.atlas.frameHeight=get(2);
            }
            result.identities.push_back(identity);
            previous=id;
        }
    }
    if (hasSprites) {
        const auto spriteCount=get(2);
        if (spriteCount>maxSprites ||
            bytes.size()!=pos+spriteCount*(2+spriteBytes)) return false;
        result.sprites.reserve(spriteCount);
        uint16_t previous=0;
        for (uint32_t i=0; i<spriteCount; ++i) {
            Sprite sprite;
            sprite.id=get(2);
            if (sprite.id<=previous || !findIdentity(result,sprite.id)) return false;
            std::copy_n(bytes.data()+pos,spriteBytes,sprite.rgba.data());
            pos+=spriteBytes;
            previous=sprite.id;
            result.sprites.push_back(std::move(sprite));
        }
    }
    layout=std::move(result);
    return true;
}

inline auto findSprite(const Layout& layout,uint32_t id) {
    const auto found=std::lower_bound(layout.sprites.begin(),layout.sprites.end(),id,
        [](const Sprite& sprite,uint32_t value) {return sprite.id<value;});
    return found!=layout.sprites.end() && found->id==id ? found : layout.sprites.end();
}

inline bool isTree(const Cell& cell) {
    return cell.foreground && cell.foreground != errorEmpty &&
           (cell.extraTag==4 || (cell.flags&treeFlag));
}

inline bool isTree(const Layout& layout,const Cell& cell) {
    const auto* identity=findIdentity(layout,cell.foreground);
    return isTree(cell) && (!identity || identity->type==seedType || cell.extraTag==4);
}

inline std::string catalogTextureName(const std::string& filename) {
    const auto name=filename.compare(0,5,"game/")==0 ? filename.substr(5) : filename;
    if (name.size()<7 || name.compare(name.size()-6,6,".rttex")!=0 ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")!=std::string::npos ||
        name.find("..")!=std::string::npos) return {};
    return name;
}

inline bool realItemName(const std::string& name) {
    return !name.empty() && name.compare(0,9,"null_item")!=0;
}

inline bool compatibleIdentity(const Layout& layout,uint16_t id,uint16_t type,const std::string& name) {
    if (!layout.hasIdentities) return true;
    const auto* found=findIdentity(layout,id);
    return found && found->type==type && found->nameHash==itemNameHash(name);
}

// The exported IDs describe placements even when we have no artwork for them.
enum class PlacementMarker { None, Extra, Wrong };

inline PlacementMarker placementMarker(const Cell& expected,const Cell& actual) {
    const auto wrong=[](uint16_t wanted,uint16_t placed) {
        return wanted && wanted!=errorEmpty && placed && placed!=wanted;
    };
    if (wrong(expected.foreground,actual.foreground) || wrong(expected.background,actual.background))
        return PlacementMarker::Wrong;
    if ((!expected.foreground && actual.foreground) || (!expected.background && actual.background))
        return PlacementMarker::Extra;
    return PlacementMarker::None;
}

inline bool sourceSpriteUsable(const Layout& layout,uint32_t id,bool tree) {
    if (layout.legacySourceArt || id>=errorEmpty) return false;
    const auto* identity=findIdentity(layout,static_cast<uint16_t>(id));
    return identity && (identity->type==seedType)==tree &&
           findSprite(layout,id)!=layout.sprites.end();
}

template<class GetType, class LogReference>
size_t unavailableReferences(const Layout& layout,GetType getType,LogReference logReference) {
    size_t missing=0;
    auto check=[&](uint32_t id,bool tree) {
        if (!id) return;
        const auto type=getType(id);
        if ((type>=0 && (!tree || type==seedType)) || sourceSpriteUsable(layout,id,tree)) return;
        ++missing;
        logReference(id);
    };
    for (const auto& cell:layout.cells) {
        check(cell.foreground,isTree(layout,cell));
        check(cell.background,false);
        for (const auto item:cell.items) check(item,false);
    }
    for (const auto& object:layout.objects) check(object.item,false);
    return missing;
}

inline bool foregroundMatches(const Cell& expected,const Cell& actual) {
    if (expected.foreground!=actual.foreground || isTree(expected)!=isTree(actual) ||
        ((expected.flags^actual.flags)&foregroundAppearance)) return false;
    if (expected.display==Display::Block || expected.display==Display::Shelf)
        return expected.display==actual.display && expected.items==actual.items;
    return true;
}

inline bool shouldPreviewBackground(const Cell& expected,const Cell& actual) {
    return expected.background && expected.background!=errorEmpty &&
           (expected.background!=actual.background || ((expected.flags^actual.flags)&backgroundAppearance));
}

inline bool displaySlotMatches(const Cell& expected,const Cell& actual,size_t slot) {
    return expected.foreground==actual.foreground && expected.display==actual.display &&
           expected.items[slot]==actual.items[slot];
}

inline bool backgroundMatches(const Cell& expected,const Cell& actual) {
    return expected.background==actual.background && !((expected.flags^actual.flags)&backgroundAppearance);
}
}
