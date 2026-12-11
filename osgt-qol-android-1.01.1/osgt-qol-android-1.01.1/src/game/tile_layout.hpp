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
constexpr size_t maxFile = headerSize + maxName + cellSize * 256 * 256 + maxObjects * objectSize;
constexpr uint16_t facingLeft = 0x20;
constexpr uint16_t treeFlag = 0x10;
constexpr uint16_t foregroundAppearance = 0xe060;
constexpr uint16_t unsetVisual = 0xffff;
constexpr uint16_t errorEmpty = 0xffff;
constexpr uint16_t backgroundAppearance = 0x0100;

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

struct Layout {
    std::string name;
    int width = 0, height = 0;
    std::vector<Cell> cells;
    std::vector<DisplayObject> objects;
};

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
    const auto name = safeName(layout.name);
    std::vector<uint8_t> bytes{'G','T','I','L',1,0};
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
    return bytes;
}

inline bool decode(const std::vector<uint8_t>& bytes, Layout& layout) {
    constexpr std::array<uint8_t,6> signature{{'G','T','I','L',1,0}};
    if (bytes.size() < headerSize || !std::equal(signature.begin(),signature.end(),bytes.begin())) return false;
    size_t pos=6;
    auto get = [&](int size) {
        uint32_t value=0;
        for (int i=0; i<size; ++i) value |= static_cast<uint32_t>(bytes[pos++]) << (8*i);
        return value;
    };
    Layout result;
    result.width=get(2); result.height=get(2);
    const auto nameSize=get(2),objectCount=get(4);
    if (!validSize(result.width,result.height) || !nameSize || nameSize>maxName || objectCount>maxObjects)
        return false;
    const auto count=static_cast<size_t>(result.width)*result.height;
    if (bytes.size()!=headerSize+nameSize+count*cellSize+objectCount*objectSize) return false;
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
    layout=std::move(result);
    return true;
}

template<class HasItem>
size_t maskUnavailable(Layout& layout, HasItem hasItem) {
    size_t missing=0;
    auto replace=[&](auto& id) {
        if(!id || hasItem(id))return false;
        id=errorEmpty;
        ++missing;
        return true;
    };
    for(auto& cell:layout.cells) {
        if(replace(cell.foreground)) {
            cell.items={};
            cell.display=Display::None;
        } else {
            for(auto& item:cell.items)replace(item);
        }
        replace(cell.background);
    }
    for(auto& object:layout.objects)replace(object.item);
    return missing;
}

inline bool isTree(const Cell& cell) {
    return cell.foreground && (cell.extraTag==4 || (cell.flags&treeFlag));
}

inline bool foregroundMatches(const Cell& expected,const Cell& actual) {
    if (expected.foreground!=actual.foreground || isTree(expected)!=isTree(actual) ||
        ((expected.flags^actual.flags)&foregroundAppearance)) return false;
    if (expected.display==Display::Block || expected.display==Display::Shelf)
        return expected.display==actual.display && expected.items==actual.items;
    return true;
}

inline bool backgroundMatches(const Cell& expected,const Cell& actual) {
    return expected.background==actual.background && !((expected.flags^actual.flags)&backgroundAppearance);
}
}
