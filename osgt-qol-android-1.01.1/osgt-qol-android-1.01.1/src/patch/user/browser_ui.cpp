#include "browser_ui.hpp"
#include "build_target.hpp"
#include "build_brick_art.hpp"
#ifdef __ANDROID__
#include "game/music_preview_android.hpp"
#include "game/tile_layout_android.hpp"
#endif
#include "browser_touch_layout.hpp"
#include "browser_device_ppi.hpp"
#include "game/game.hpp"
#include "game/local_weather.hpp"
#include "game/local_wardrobe.hpp"
#include "game/signatures.hpp"
#include "game/struct/entity.hpp"
#include "game/struct/entityutils.hpp"
#include "game/struct/rtrect.hpp"
#include "game/struct/renderutils.hpp"
#include "game/struct/components/gamelogic.hpp"
#include "game/struct/netavatar/netavatar.hpp"
#include "game/struct/graphics/surface.hpp"
#include "patch/patch.hpp"
#include <array>
#include <chrono>
#include <limits>
#include <map>
#include <set>
#include <memory>
#include <cstring>
#include <cstdio>
#include <sstream>

// 4.03 uses non-trivial CL_Vec2 values: its by-value arguments are indirect on
// AArch64. Keep those signatures indirect, as in the supplied QOL bindings.
DEFINE_GAME_FUNCTION(CreateOverlayEntity, Entity*, Entity*, const std::string&, const std::string&, float, float);
DEFINE_GAME_FUNCTION(CreateTextButtonEntity, Entity*, Entity*, const std::string&, float, float,
                     const std::string&, bool, int, const std::string&, bool, const std::string&, bool, bool);
DEFINE_GAME_FUNCTION(AddBMPRectAroundEntity, void, Entity*, uint32_t, uint32_t, float, bool, float, uint32_t, bool);
DEFINE_GAME_FUNCTION(EntitySetScaleBySize, void, Entity*, const CL_Vec2f&, bool, bool);
#ifdef __ANDROID__
DEFINE_GAME_FUNCTION(TileArtLoad, bool, SurfaceAnim*, uint8_t*, int);
DEFINE_GAME_FUNCTION(TileArtDestroy, void, SurfaceAnim*);
DEFINE_GAME_FUNCTION(TileArtSetSmoothing, void, SurfaceAnim*, bool);
#endif


namespace browser_ui {
namespace {
using namespace gt::ui;
constexpr const char* kEnabled = "osgt_qol_browser_chat";
constexpr const char* kOverlapChat = "osgt_qol_controls_overlap_chat";
constexpr const char* kPanelChat = "osgt_qol_chat_in_menus_and_dialogs";
constexpr const char* kHandles = "osgt_qol_browser_handles";
constexpr const char* kHorizontal = "interface/handle_horizontal.rttex";
constexpr int kBuild = 4;
constexpr int kMaxControls = ControlEditModel::max_buttons;
constexpr const char* kExtraLayout = "qolExtraControls";
const char* kControlLabels[] = {"Left", "Right", "Jump", "Punch", "Build"};
const char* kControls[] = {"TouchLeft", "TouchRight", "JumpButton", "PunchButton"};
const char* kControlArt[] = {"interface/large/left_arrow.rttex", "interface/large/right_arrow.rttex",
                             "interface/large/jump_icon.rttex", "interface/large/punch_icon.rttex"};
const char* kScale[] = {"ctrlScaleL", "ctrlScaleR", "ctrlScaleJ", "ctrlScaleP"};
const char* kX[] = {"ctrlOffXL", "ctrlOffXR", "ctrlOffXJ", "ctrlOffXP"};
const char* kY[] = {"ctrlOffYL", "ctrlOffYR", "ctrlOffYJ", "ctrlOffYP"};

struct Native {
    void* (*fileManager)();
    uint8_t* (*readAsset)(void*,std::string,int*,bool,bool);
    void (*setVariant)(Variant*, const Variant&);
    void (*setPos)(Entity*, const CL_Vec2f&);
    void (*setSize)(Entity*, const CL_Vec2f&);
    void (*setScale)(Entity*, const CL_Vec2f&);
    Entity* (*rect)(Entity*, const CL_Vec2f&, const CL_Vec2f&, uint32_t, int);
    bool (*remove)(Entity*, Entity*, bool);
    // Native SetName takes a non-trivial by-value string (indirect on ARM64).
    void (*setName)(Entity*, const std::string&);
    void* (*getTouch)(BaseApp*, int);
    void (*claim)(void*, bool, Entity*);
    int (*message)(const VariantList*);
    void (*save)(App*);
    unsigned char* inventory;
    void (*updateTouch)();
    void (*grabEnd)(VariantList*);
    void (*showLogGrabber)();
    Entity* (*initConnection)();
    Entity* (*worldSelect)(Entity*,const char*,bool);
    void (*mainMenu)(VariantList*);
    Entity* (*dialogMenu)(Entity*,const std::string&);
    Entity* (*pauseMenu)(Entity*);
    Entity* (*optionsMenu)(Entity*,bool);
    void (*killDialog)(Entity*,bool,bool);
    void (*dialogSelect)(VariantList*);
    bool (*dialogIsOpen)(GameLogicComponent*);
    void (*levelTouch)(void*,const CL_Vec2f&,bool);
    NetAvatar* (*localPlayer)(GameLogicComponent*);
    void (*levelTouchAdded)(EntityComponent*,Entity*);
    void (*levelTouchRemoved)(EntityComponent*);
    void (*avatarIcon)(void*,int);
    void* (*worldRenderer)();
    bool (*resetWeather)(void*);
    unsigned (*weatherRevision)(void*,const void*);
    void* (*wardrobeAvatar)();
    game::local_wardrobe::Selection (*wardrobeSelection)();
    void (*restoreWardrobe)(const game::local_wardrobe::Selection&);
    std::vector<game::local_wardrobe::Choice> (*wardrobeChoices)();
    Entity* (*wardrobeIcon)(Entity*,int);
    void (*setItemFrame)(EntityComponent*,int,int,int);
    bool (*wardrobeToggle)(int);
    bool (*wardrobeSelected)(int);
    bool (*selectPunchEffect)(int);
    int (*selectedPunchEffect)();
    void (*setText)(Entity*,const std::string&);
    bool (*nativeUI)();
    void (*wardrobeReset)();
    const char* (*weatherPreview)(void*,int,const std::string&);
    Entity* (*createChatInput)(bool);
    void (*killChatInput)(bool);
    void (*activateChatInput)(Entity*);
    void (*sendPacket)(int,const std::string&,void*);
    void (*hideMenus)(bool,bool,bool,bool);
    void (*showMenus)(bool,bool,bool,bool);
    void (*morph)(Entity*,const std::string&,const CL_Vec2f&,unsigned,int,int);
    void (*morphFloat)(Entity*,const std::string&,float,unsigned,int,int);
    bool (*removeComponent)(Entity*,const std::string&);
    void (*arcadeStart)(EntityComponent*,CL_Vec2f&,unsigned);
    void (*arcadeMove)(EntityComponent*,CL_Vec2f&,unsigned);
    void (*arcadeEnd)(EntityComponent*,CL_Vec2f&,unsigned);
    void (*defaultLogGeometry)(App*,CL_Vec2f&,CL_Vec2f&);
    void (*back)(VariantList*);
    void (*logChanged)(Variant*);
    bool (*large)();
    void (*reloadOverlay)(EntityComponent*,Variant*);
    void (*drawOverlay)(EntityComponent*,VariantList*);
    void (*arcadeInput)(EntityComponent*,VariantList*);
    void (*setSurface)(EntityComponent*,void*,bool);
    void* (*resources)();
    void* (*surface)(void*,const std::string&,bool);
    void (*appUpdate)(App*);
    Entity* (*createCheckBox)(Entity*,const std::string&,const std::string&,float,float,
                              bool,uint32_t,float,bool,const std::string&,bool,const std::string&);
    void (*checkBox)(Entity*,bool,bool);
    void (*resizeControl)(uint32_t,bool,const std::string&);
    float (*enforceFont)(uint32_t,float,float);
    float (*logScale)();
    Entity* (*entity)(Entity*,const std::string&);
    EntityComponent* (*component)(Entity*,const std::string&,bool);
    void* (*getInventory)();
    float* lastLogY;
} n;
// Verified against BaseAppC2, BaseApp::Update and BaseApp::OnMessage in the
// supplied 4.03 ELF. The original QOL BaseApp header omits a void signal at
// +0x20; its named update/move fields therefore address the wrong signals.
using NativeSignal = boost::signals2::signal<void(VariantList*)>;
static_assert(sizeof(NativeSignal)==24,"4.03 signal ABI mismatch");
constexpr unsigned kInputSignalOffset=0x08, kMoveSignalOffset=0x38, kUpdateSignalOffset=0x68, kRenderSignalOffset=0x80;
NativeSignal& appSignal(unsigned offset) {
    return *reinterpret_cast<NativeSignal*>(reinterpret_cast<unsigned char*>(real::GetApp())+offset);
}
bool ready = false, applying = false, openRequested = false;
int closeRequested = 0; // 1 Done, 2 Cancel
float width() { return real::GetScreenSizeXf(); }
float height() { return real::GetScreenSizeYf(); }
Entity* root() { return ready ? real::GetApp()->m_pEntityRoot : nullptr; }
Entity* find(const std::string& name, Entity* parent = nullptr) {
    if (!parent) parent = root();
    return parent ? n.entity(parent,name) : nullptr;
}
Variant* pref(const char* key) { return real::GetApp()->GetVar(key); }
float number(const char* key, float def) {
    Variant* v = pref(key);
    if (v->GetType() != Variant::TYPE_FLOAT || !std::isfinite(v->GetFloat())) return def;
    return v->GetFloat();
}
bool enabled() { return ready && pref(kEnabled)->GetUINT32() == 1; }
bool panelChatEnabled() { return ready && pref(kPanelChat)->GetUINT32()==1; }
bool handlesEnabled() { return ready && pref(kHandles)->GetUINT32() == 1; }
void set(Variant* v, const Variant& value) {
    if (v->GetType() == value.GetType()) {
        switch (v->GetType()) {
        case Variant::TYPE_FLOAT: if (v->GetFloat() == value.GetFloat()) return; break;
        case Variant::TYPE_UINT32: if (v->GetUINT32() == value.GetUINT32()) return; break;
        case Variant::TYPE_VECTOR2: if (v->GetVector2() == value.GetVector2()) return; break;
        case Variant::TYPE_RECT: if (v->GetRect() == value.GetRect()) return; break;
        case Variant::TYPE_STRING: if (v->GetString() == std::string(value.GetString())) return; break;
        default: break;
        }
    }
    n.setVariant(v, value);
}
void set(Entity* e, const char* key, const Variant& value) { if (e) set(e->GetVar(key), value); }
CL_Vec2f vec(Entity* e, const char* key) { return e->GetVar(key)->GetVector2(); }
void pos(Entity* e, float x, float y) { if (e && !(vec(e,"pos2d") == CL_Vec2f(x,y))) n.setPos(e, CL_Vec2f(x, y)); }
void size(Entity* e, float x, float y) { if (e && !(vec(e,"size2d") == CL_Vec2f(x,y))) n.setSize(e, CL_Vec2f(x, y)); }
void scale(Entity* e, CL_Vec2f s) { if (e && !(vec(e,"scale2d") == s)) n.setScale(e, s); }
float& info(unsigned offset) { return *reinterpret_cast<float*>(n.inventory + offset); }

// Snapshots belong to native entity lifetimes. A destructor notification removes
// the entry before native children/components are destroyed (EntityD2 + 0x40).
// There are no cached Entity pointers in persistent settings.
struct Geometry {
    CL_Vec2f p, s, scale;
    uint32_t alignment;
    Rectf padding;
};
// Native entities may outlive this module's static teardown. These registries
// have process lifetime; individual entity/session entries are still removed.
std::map<Entity*, Geometry>& originals = *new std::map<Entity*, Geometry>;
Geometry read(Entity* e) {
    return {vec(e, "pos2d"), vec(e, "size2d"), vec(e, "scale2d"),
            e->GetVar("alignment")->GetUINT32(), e->GetVar("touchPadding")->GetRect()};
}
Geometry& remember(Entity* e) {
    auto it = originals.find(e);
    if (it == originals.end()) {
        it = originals.emplace(e, read(e)).first;
        e->sig_onRemoved.connect([](Entity* dead) { originals.erase(dead); });
    }
    return it->second;
}
void restore(Entity* e) {
    auto it = originals.find(e);
    if (it == originals.end()) return;
    Geometry g = it->second;
    set(e, "alignment", Variant(g.alignment));
    scale(e, g.scale); size(e, g.s.x, g.s.y); pos(e, g.p.x, g.p.y);
    set(e, "touchPadding", Variant(g.padding));
}
CL_Vec2f anchor(uint32_t a, float w, float h) {
    switch (a) {
    case ALIGNMENT_CENTER: return {w * .5f, h * .5f};
    case ALIGNMENT_DOWN_CENTER: return {w * .5f, h};
    case ALIGNMENT_UPPER_RIGHT: return {w, 0};
    case ALIGNMENT_DOWN_LEFT: return {0, h};
    case ALIGNMENT_UPPER_CENTER: return {w * .5f, 0};
    case ALIGNMENT_LEFT_CENTER: return {0, h * .5f};
    case ALIGNMENT_DOWN_RIGHT: return {w, h};
    case ALIGNMENT_RIGHT_CENTER: return {w, h * .5f};
    default: return {0, 0};
    }
}
void screenPos(Entity* e,float x,float y) {
    for (Entity* q=e->GetParent();q;q=q->GetParent()) {
        CL_Vec2f p=vec(q,"pos2d");x-=p.x;y-=p.y;
    }
    pos(e,x,y);
}
void screenTopLeft(Entity* e,float x,float y) {
    const CL_Vec2f sz=vec(e,"size2d");
    const CL_Vec2f offset=anchor(e->GetVar("alignment")->GetUINT32(),sz.x,sz.y);
    screenPos(e,x+offset.x,y+offset.y);
}
Box boxAt(Entity* e, CL_Vec2f p, CL_Vec2f s, uint32_t alignment) {
    CL_Vec2f a = anchor(alignment,s.x,s.y);
    // Controls and editor widgets are in their parent's coordinate space. Include
    // all parent translations; native GameMenu/TouchControlsBG have unit scale.
    for (Entity* q = e->GetParent(); q; q = q->GetParent()) {
        CL_Vec2f qp = vec(q, "pos2d"); p.x += qp.x; p.y += qp.y;
    }
    return {p.x - a.x, p.y - a.y, p.x - a.x + s.x, p.y - a.y + s.y};
}
Box box(Entity* e) {
    return boxAt(e,vec(e,"pos2d"),vec(e,"size2d"),e->GetVar("alignment")->GetUINT32());
}
void place(Entity* e, const Box& b, const Geometry& g) {
    float f = g.s.x > 0 ? b.w() / g.s.x : 1;
    scale(e, CL_Vec2f(g.scale.x * f, g.scale.y * f));
    // Explicit native SetSize2DEntity keeps the same size cached by touch handlers.
    size(e, b.w(), b.h());
    CL_Vec2f a = anchor(g.alignment, b.w(), b.h());
    float px = 0, py = 0;
    for (Entity* q = e->GetParent(); q; q = q->GetParent()) {
        CL_Vec2f p = vec(q, "pos2d"); px += p.x; py += p.y;
    }
    pos(e, b.l + a.x - px, b.t + a.y - py);
    set(e, "touchPadding", Variant(Rectf(0, 0, 0, 0)));
}
bool world() {
    if (!root()) return false;
    GameLogicComponent* gl = real::GetApp()->GetGameLogic();
    return gl && gl->m_pWorld && find("GameMenu") && find("ItemsParent");
}
Entity* inventoryHandle() {
    // InventoryMenuCreate stores the handle on the active native component at
    // +0x110. Resolve the live owner, rather than a fading duplicate in the tree.
    if (world()) if (void* inv=n.getInventory()) {
        Entity* grab=*reinterpret_cast<Entity**>(static_cast<unsigned char*>(inv)+0x110);
        if (grab && n.entity(grab,"InventoryGrab")) return grab;
    }
    return find("InventoryGrab");
}
bool shown(Entity* e) {
    for (Entity* p=e;p;p=p->GetParent()) {
        Variant* a=p->GetShared()->GetVarIfExists("alpha");
        if (a && a->GetType()==Variant::TYPE_FLOAT && a->GetFloat()<=.01f) return false;
        Variant* v=p->GetShared()->GetVarIfExists("visible");
        if (v && v->GetType()==Variant::TYPE_UINT32 && !v->GetUINT32()) return false;
    }
    return true;
}
bool menuOpen() {
    const char* screens[] = {"OptionsMenu", "OptionsPage", "MainMenu", "InitConnection", "ConnectMenu", "WorldSelectMenu",
                             "GenericDialog", "GenericDialogMenu", "GenericDialogClosing", "StoreMenu", "PauseMenu", "LoadingMessage", "LoginMenu"};
    for (const char* name : screens) if (Entity* e=find(name)) if (shown(e)) return true;
    return false;
}
ControlTuning loadTuning() {
    ControlTuning t;
    t.off_x = number("ctrlOffX", 0); t.off_y = number("ctrlOffY", 0);
    t.scale_all = clamp_scale(number("ctrlScale", 1));
    for (int i = 0; i < 4; ++i) {
        t.scale[i] = clamp_scale(number(kScale[i], 1));
        t.own_x[i] = number(kX[i], 0); t.own_y[i] = number(kY[i], 0);
    }
    return t;
}
struct ExtraControl {
    int kind, target;
    float x, y, scale;
};

std::vector<ExtraControl> loadExtraControls() {
    std::vector<ExtraControl> controls;
    const auto* value=pref(kExtraLayout);
    if (value->GetType()!=Variant::TYPE_STRING) return controls;
    std::istringstream input(value->GetString());
    ExtraControl extra;
    while (controls.size()<kMaxControls-4 && input >> extra.kind >> extra.x >> extra.y >> extra.scale >> extra.target) {
        if (extra.kind>=0 && extra.kind<=kBuild && extra.target>=-2 && extra.target<=2 && std::isfinite(extra.x) &&
            std::isfinite(extra.y) && std::isfinite(extra.scale)) {
            extra.x=std::max(0.f,std::min(1.f,extra.x));
            extra.y=std::max(0.f,std::min(1.f,extra.y));
            extra.scale=clamp_scale(extra.scale);
            controls.push_back(extra);
        }
    }
    return controls;
}

void saveTuning(const ControlTuning& t, const ControlEditModel* model=nullptr) {
    set(pref("ctrlOffX"), Variant(t.off_x)); set(pref("ctrlOffY"), Variant(t.off_y));
    set(pref("ctrlScale"), Variant(t.scale_all));
    for (int i = 0; i < 4; ++i) {
        set(pref(kScale[i]), Variant(t.scale[i])); set(pref(kX[i]), Variant(t.own_x[i]));
        set(pref(kY[i]), Variant(t.own_y[i]));
    }
    std::ostringstream extras;
    extras.precision(9);
    if (model) for (int i=4;i<model->count();++i) {
        const Box& b=model->button_box(i);
        extras << model->kind(i) << ' ' << b.cx()/width() << ' ' << b.cy()/height()
               << ' ' << model->button_scale(i) << ' ' << model->target(i) << '\n';
    }
    set(pref(kExtraLayout),Variant(extras.str()));
    n.save(real::GetApp());
}

std::string previewButtonId(const char* category,int id) {
    char button[32];
    ::snprintf(button,sizeof(button),"qol_%s_%d",category,id);
    return button;
}
constexpr int kOpenWeatherDialog=-2, kNoWeatherRequest=-3, kResetWeather=-1;
struct WeatherRequest {
    int id=kNoWeatherRequest;
    void* world=nullptr;
    std::string parameter;
} weatherRequest;
int weatherForm=0;
size_t weatherPage=0;
constexpr size_t kWeatherColumns=4, kWeatherRows=4;
constexpr size_t kWeatherPageSize=kWeatherColumns*kWeatherRows;
constexpr size_t kWeatherCount=sizeof(game::local_weather::kChoices)/sizeof(game::local_weather::kChoices[0]);
constexpr size_t kWeatherPages=(kWeatherCount+kWeatherPageSize-1)/kWeatherPageSize;
bool changingWeatherView=false;
constexpr const char* kKeepWeather="qolKeepLocalWeather";
constexpr const char* kWeatherId="qolLocalWeatherId";
constexpr const char* kWeatherParameter="qolLocalWeatherParameter";
constexpr const char* kKeepItems="qolKeepLocalItems";
constexpr const char* kItemsSelection="qolLocalItemsSelection";
struct AppliedWeather {
    const void* world=nullptr;
    void* renderer=nullptr;
    unsigned revision=0;
    int id=kResetWeather;
    std::string parameter;
    bool previewApplied=false;
} appliedWeather;
const void* appliedOutfitWorld=nullptr;
void* appliedOutfitAvatar=nullptr;

bool keepPreview(const char* key) { return pref(key)->GetUINT32()==1; }
std::string previewPreference(const char* key) {
    auto* value=pref(key);
    return value->GetType()==Variant::TYPE_STRING ? value->GetString() : std::string();
}
void saveWeatherChoice(int id,const std::string& parameter) {
    set(pref(kWeatherId),Variant(static_cast<uint32_t>(id>0 ? id : 0)));
    set(pref(kWeatherParameter),Variant(parameter));
}
void saveOutfitChoice() {
    std::ostringstream items;
    for (int id:n.wardrobeSelection()) items<<id<<' ';
    set(pref(kItemsSelection),Variant(items.str()));
}
void changeKeepWeather(bool keep) {
    set(pref(kKeepWeather),Variant(static_cast<uint32_t>(keep)));
    void* renderer=n.worldRenderer();
    const auto* current=real::GetApp()->GetGameLogic()->m_pWorld;
    const bool currentPreview=keep && renderer==appliedWeather.renderer && current==appliedWeather.world &&
        n.weatherRevision(renderer,current)==appliedWeather.revision;
    saveWeatherChoice(currentPreview?appliedWeather.id:kResetWeather,
                      currentPreview?appliedWeather.parameter:std::string());
    n.save(real::GetApp());
}
void changeKeepItems(bool keep) {
    set(pref(kKeepItems),Variant(static_cast<uint32_t>(keep)));
    if (keep) {
        saveOutfitChoice();
        appliedOutfitWorld=real::GetApp()->GetGameLogic()->m_pWorld;
        appliedOutfitAvatar=n.wardrobeAvatar();
    } else {
        set(pref(kItemsSelection),Variant(std::string()));
    }
    n.save(real::GetApp());
}
Entity* localPreviewDialog=nullptr;
bool wardrobeDialog=false;
bool punchEffectsDialog=false;
bool musicDialog=false;
#ifdef __ANDROID__
bool tilesDialog=false;
const World* tilesRequestWorld=nullptr;
const World* tilesPanelWorld=nullptr;
size_t tilesPage=0;
std::string pendingTilesDelete;
std::vector<std::string> tilesPanelFiles;
std::chrono::steady_clock::time_point nextTilesRefresh;
#endif
#ifdef __ANDROID__
const void* musicRequestWorld=nullptr;
enum class MusicForm { Library, Bpm, Delete, Tile };
MusicForm musicForm=MusicForm::Library;
bool musicHasForm() { return musicForm!=MusicForm::Library; }
std::string pendingSongDelete;
int musicTile=-1;
#endif
constexpr const char* kWardrobeSlots[]={"Hat","Shirt","Pants","Shoes","Face","Hand","Back","Hair","Chest"};
constexpr size_t kWardrobeColumns=6, kWardrobeRows=4;
constexpr size_t kWardrobePageSize=kWardrobeColumns*kWardrobeRows;
constexpr size_t kEffectColumns=3, kEffectRows=5;
constexpr size_t kEffectPageSize=kEffectColumns*kEffectRows;
std::array<std::vector<game::local_wardrobe::Choice>,9> wardrobeCatalog;
int wardrobeSlot=-1;
size_t wardrobePage=0;
int lastWardrobeItem=0;
enum : int {
    kOpenPunchEffects=-5, kResetPunchEffect=-4, kShowWardrobePage=-3,
    kOpenWardrobe=-2, kResetWardrobe=-1, kNoWardrobeRequest=0, kPunchEffectButton=65536
};
struct WardrobeRequest {
    int id=kNoWardrobeRequest;
    void* world=nullptr;
} wardrobeRequest;
const void* wardrobeDialogWorld=nullptr;
void requestWardrobe(int id) {
    wardrobeRequest={id,world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr};
}
bool localPreviewTransition=false;
bool creatingWeatherPicker=false;

void activateTextInput(Entity* input) {
    // The native dialog parser activates the first text field during creation.
    // Swallow only that creation-time activation so taps still edit the field.
    if (!creatingWeatherPicker) n.activateChatInput(input);
}
void broadcastAvatarIcon(void* avatar,int state) {
    if (!localPreviewTransition) n.avatarIcon(avatar,state);
}
int weatherFirstFrame=kNoWeatherRequest;

const char* localWeatherName(int id) {
    if (const auto* weather=game::local_weather::find(id)) return weather->name;
    return id==kResetWeather ? "Server weather" : "Picker";
}
std::string weatherStatusPath() {
    const std::string path=real::GetSavePath();
    return path.empty() ? std::string() : path+"qol-local-weather.status";
}
void markWeatherStatus(int id,const char* step) {
    const std::string path=weatherStatusPath();
    if (path.empty()) return;
    if (std::FILE* file=std::fopen(path.c_str(),"w")) {
        std::fprintf(file,"%s - %s",localWeatherName(id),step);
        std::fclose(file);
    }
}
std::string weatherStatus() {
    const std::string path=weatherStatusPath();
    if (path.empty()) return {};
    std::FILE* file=std::fopen(path.c_str(),"r");
    if (!file) return {};
    char line[110]{};
    std::fgets(line,sizeof(line),file);
    std::fclose(file);
    return line;
}
void requestWeather(int id,const std::string& parameter={}) {
    weatherRequest={id,world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr,parameter};
    markWeatherStatus(id,"queued");
}
const char* weatherField(int id) {
    switch (id) {
    case game::local_weather::kHeatwave: return "qol_heatwave_rgb";
    case game::local_weather::kStuff: return "qol_stuff_item";
    case game::local_weather::kBackground: return "qol_background_item";
    default: return nullptr;
    }
}

bool isInPreviewDialog(Entity* entity) {
    if (!localPreviewDialog) return false;
    for (Entity* node=entity; node; node=node->GetParent())
        if (node==localPreviewDialog) return true;
    return false;
}

enum class EditorStep : unsigned {
    Requested=1, ReadControls, CreateRoot, CreateFrames, CreateLabels,
    LayoutWidgets, ObserveLifetime, SuspendOptions, FirstFrame, FirstTouch, Close, NameRoot,
};

std::string editorStatusPath() {
    const std::string path=real::GetSavePath();
    return path.empty() ? std::string() : path+"qol-control-editor.status";
}
void markEditorStep(EditorStep step) {
    const std::string path=editorStatusPath();
    if (path.empty()) return;
    if (std::FILE* file=std::fopen(path.c_str(),"w")) {
        std::fprintf(file,"%u\n",static_cast<unsigned>(step));
        std::fclose(file);
    }
}
void clearEditorStep() {
    const std::string path=editorStatusPath();
    if (!path.empty()) std::remove(path.c_str());
}
const char* interruptedEditorStep() {
    const std::string path=editorStatusPath();
    if (path.empty()) return nullptr;
    std::FILE* file=std::fopen(path.c_str(),"r");
    if (!file) return nullptr;
    unsigned step=0;
    const bool valid=std::fscanf(file,"%u",&step)==1;
    std::fclose(file);
    if (!valid) return nullptr;
    switch (static_cast<EditorStep>(step)) {
    case EditorStep::Requested: return "waiting for game update";
    case EditorStep::ReadControls: return "reading touch controls";
    case EditorStep::CreateRoot: return "creating editor root";
    case EditorStep::CreateFrames: return "creating control outlines";
    case EditorStep::CreateLabels: return "creating editor buttons and labels";
    case EditorStep::LayoutWidgets: return "positioning editor widgets";
    case EditorStep::ObserveLifetime: return "registering editor cleanup";
    case EditorStep::SuspendOptions: return "hiding Options";
    case EditorStep::FirstFrame: return "drawing the first editor frame";
    case EditorStep::FirstTouch: return "processing the first editor touch";
    case EditorStep::Close: return "closing the editor";
    case EditorStep::NameRoot: return "naming the editor root";
    }
    return nullptr;
}

enum EditorAction {
    SelectAll=4, MatchY, MatchSize, ResetLayout, Done, Cancel, RemoveControl,
    AddControl, SetBuildTarget=AddControl+5, SelectBuild=SetBuildTarget+5
};
struct Widget { Entity* entity; Box bounds; int action; Entity* background=nullptr; };
struct Editor {
    Entity* overlay = nullptr;
    Entity* controlLayer = nullptr;
    std::array<Entity*,kMaxControls> previewGroups{}, previews{};
    std::array<EntityComponent*,4> gameplayRenderers{};
    std::array<EntityComponent*,4> gameplayInputs{};
    std::array<uint32_t,4> gameplayInputDisabled{};
    std::array<Geometry,kMaxControls> previewGeometry{};
    std::array<Entity*,kMaxControls> badgeBackgrounds{};
    std::unique_ptr<ControlEditModel> model;
    std::vector<Widget> widgets;
    std::array<Entity*, kMaxControls> badges{};
    std::array<std::array<Entity*,9>,kMaxControls> frames{};
    float W = 0, H = 0;
    unsigned font = 1;
    float fontScale = 1;
    Box panelBounds{};
    int finger = -1, hit = -1, corner = -1, widget = -1;
    CL_Vec2f start, centre;
    float distance = 1;
    bool moved = false, selected = false, closing = false;
    bool firstFrame = true, firstTouch = true;
    std::array<bool,11> captured{};
    boost::signals2::scoped_connection removed;
};
std::unique_ptr<Editor>& editor = *new std::unique_ptr<Editor>;
Boxes defaults{}, savedLayout{}, current{};

bool controlEntities(std::array<Entity*, 4>& buttons) {
    Entity* bg = find("TouchControlsBG");
    if (!bg) return false;
    for (int i = 0; i < 4; ++i) { buttons[i] = find(kControls[i], bg); if (!buttons[i]) return false; }
    return true;
}
Box extraDefault(const Boxes& stock,int kind) {
    if (kind!=kBuild) return stock[kind];
    const Box& punch=stock[kPunch];
    const float radius=std::min(punch.w(),punch.h())*.5f;
    return {punch.cx()-radius,punch.cy()-radius,punch.cx()+radius,punch.cy()+radius};
}
Box extraBox(const Box& base,float x,float y,float factor,float W,float H) {
    factor=std::min({factor,W/base.w(),H/base.h()});
    const float w=base.w()*factor,h=base.h()*factor;
    const float l=std::max(0.f,std::min(W-w,x-w*.5f));
    const float t=std::max(0.f,std::min(H-h,y-h*.5f));
    return {l,t,l+w,t+h};
}

std::set<EntityComponent*>& buildArtRenderers=*new std::set<EntityComponent*>;

#ifdef __ANDROID__
const BuildPalette& buildArtPalette() {
    // Read through the game's file manager so packed stock textures are
    // unpacked the same way as they are for the existing touch controls.
    static const BuildPalette palette=[] {
        if (!n.fileManager || !n.readAsset) return BuildPalette{};
        void* files=n.fileManager();
        if (!files) return BuildPalette{};
        int size=0;
        std::unique_ptr<uint8_t[]> art(n.readAsset(files,kControlArt[kJump],&size,true,true));
        return stockBuildPalette(art.get(),size>0 ? static_cast<size_t>(size) : 0);
    }();
    return palette;
}

SurfaceAnim* buildArtSurface() {
    // Use the same native RTTEX loader as the tile preview. A memory-backed
    // surface needs to be recreated if Android drops its graphics resources.
    if (!real::TileArtLoad || !real::TileArtDestroy) return nullptr;
    alignas(SurfaceAnim) static unsigned char storage[sizeof(SurfaceAnim)];
    static SurfaceAnim* surface=nullptr;
    static auto retryAfter=std::chrono::steady_clock::time_point::min();
    if (surface && surface->m_texture!=0xffff) return surface;
    const auto now=std::chrono::steady_clock::now();
    if (now<retryAfter) return nullptr;
    if (surface) real::TileArtDestroy(surface);
    surface=new(storage) SurfaceAnim;
    surface->m_texType=Surface::TYPE_GUI;
    static auto texture=makeBuildTexture(buildArtPalette());
    if (!real::TileArtLoad(surface,texture.data(),static_cast<int>(texture.size())) || surface->m_texture==0xffff ||
        surface->GetWidth()<=0 || surface->GetHeight()<=0) {
        real::TileArtDestroy(surface);
        surface=nullptr;
        retryAfter=now+std::chrono::seconds(1);
        return nullptr;
    }
    surface->SetupAnim(1,1);
    if (real::TileArtSetSmoothing) real::TileArtSetSmoothing(surface,true);
    return surface;
}
#endif

Entity* createControlArt(Entity* parent,const std::string& name,int kind,Entity* stock) {
    const char* fallback=kControlArt[kind==kBuild?kPunch:kind];
    std::string art=fallback;
    if (stock) if (auto* render=n.component(stock,"OverlayRender",false)) {
        const auto* file=render->GetVar("fileName");
        if (file->GetType()==Variant::TYPE_STRING) {
            const std::string custom=file->GetString();
            if (!custom.empty()) art=custom;
        }
    }
    Entity* entity=real::CreateOverlayEntity(parent,name,art,0,0);
    if (entity && kind==kBuild) {
        auto* render=n.component(entity,"OverlayRender",false);
        if (!render) {
            n.remove(parent,entity,true);
            return nullptr;
        }
        // Keep the native overlay's geometry and render order. Its draw hook
        // substitutes the brick artwork for the stock punch texture.
        buildArtRenderers.insert(render);
        entity->sig_onRemoved.connect([render](Entity*) { buildArtRenderers.erase(render); });
    }
    return entity;
}

struct RuntimeControl {
    ExtraControl layout;
    Entity* entity;
    Geometry geometry;
    Box bounds{};
    int finger=-1;
    const World* buildWorld=nullptr;
    BuildTileGate buildTiles;
};
void placeRuntimeControl(const RuntimeControl& control) {
    Box b=control.bounds;
    if (control.finger>=0) {
        const float dx=b.w()*.075f,dy=b.h()*.075f;
        b={b.l-dx,b.t-dy,b.r+dx,b.b+dy};
    }
    place(control.entity,b,control.geometry);
}
Entity* extraControlLayer=nullptr;
std::vector<RuntimeControl> runtimeControls;
float buildIdleOpacity=.45f;

bool runtimeControlShown(const std::array<Entity*,4>& stock,int kind) {
    return kind==kBuild ? shown(stock[kLeft]->GetParent()) : shown(stock[kind]);
}
void removeExtraControls() {
    if (extraControlLayer) n.remove(extraControlLayer->GetParent(),extraControlLayer,true);
}

void syncExtraControls(const std::array<Entity*,4>& stock) {
    const auto layout=loadExtraControls();
    Entity* hud=stock[0]->GetParent()->GetParent();
    bool same=extraControlLayer && extraControlLayer->GetParent()==hud && runtimeControls.size()==layout.size();
    if (same) for (size_t i=0;i<layout.size();++i)
        same &= layout[i].kind==runtimeControls[i].layout.kind;
    if (!same) {
        removeExtraControls();
        if (layout.empty()) return;
        extraControlLayer=n.rect(hud,CL_Vec2f(0,0),CL_Vec2f(0,0),0,0);
        if (!extraControlLayer) return;
        extraControlLayer->sig_onRemoved.connect([](Entity*) {
            extraControlLayer=nullptr;
            runtimeControls.clear();
            buildIdleOpacity=.45f;
        });
        for (const ExtraControl& item:layout) {
            Entity* reference=stock[item.kind==kBuild?kPunch:item.kind];
            Entity* art=createControlArt(extraControlLayer,"QOLExtraControl",item.kind,reference);
            runtimeControls.push_back({item,art,art?read(art):Geometry{}});
        }
    } else for (size_t i=0;i<layout.size();++i) {
        runtimeControls[i].layout=layout[i];
    }
}

void applyControls() {
    std::array<Entity*, 4> buttons;
    if (!world() || !controlEntities(buttons)) return;
    if (!editor) syncExtraControls(buttons);
    Boxes orig;
    for (int i=0;i<4;++i) {
        const Geometry& stock=remember(buttons[i]);
        orig[i]=boxAt(buttons[i],stock.p,stock.s,stock.alignment);
    }
    if (!editor) defaults = corrected_default(orig, width(), height());
    const ControlTuning t = editor ? editor->model->tuning() : loadTuning();
    // A saved editor layout also works with the browser-chat preference off.
    if (!editor) savedLayout=place_controls(orig,t,true,width(),height());
    const bool stockLayout=!enabled() && t.is_default() && !editor;
    if (stockLayout && runtimeControls.empty()) { current=orig; return; }
    current=editor ? editor->model->boxes() : (stockLayout ? orig : savedLayout);
    if (!editor) {
        AvoidRects obstacles;
        // Browser compute_avoid_target uses the actual panel/quick-slot rects.
        // ItemsParent is a full-width container, not a visible obstacle: using
        // it lifts the outer buttons even though the backpack is in the centre.
        for (const char* name:{"InventoryBGMenu","ToolSelectMenu"}) {
            if (Entity* e=find(name)) if (shown(e)) {
                Box b=box(e);
                if (b.w()>0 && b.h()>0 && b.t<height()) obstacles.add_above(b);
            }
        }
        if (!pref(kOverlapChat)->GetUINT32()) {
            for (const char* name:{"LogRectBG","ConsoleInputBG"})
                if (Entity* e=find(name)) if (shown(e)) obstacles.add_below(box(e));
        }
        auto shifts = avoid_shifts(current, obstacles, height(), std::round(height() * .006f));
        if (!stockLayout) for (int i = 0; i < 4; ++i) current[i] = moved(current[i], 0, shifts[i]);
        for (RuntimeControl& control:runtimeControls) {
            if (!control.entity) continue;
            const auto& layout=control.layout;
            Box b=extraBox(extraDefault(defaults,layout.kind),layout.x*width(),layout.y*height(),
                           layout.scale,width(),height());
            const Boxes single{{b,{},{},{}}};
            const int index=0;
            b=moved(b,0,avoid_shift_group(single,obstacles,&index,1,height(),std::round(height()*.006f)));
            control.bounds=b;
            placeRuntimeControl(control);
        }
    }
    if (stockLayout) return;
    for (int i=0;i<4;++i) {
        Entity* button=buttons[i];
        const Geometry& stock=originals.at(button);
        Box target=current[i];
        if (!editor && button->GetVar("qolBrowserControlPressed")->GetUINT32()) {
            // The native arcade handler scales stock widths by 1.15 while
            // pressed. Use that factor with the saved width instead.
            constexpr float pressFactor=1.15f;
            const CL_Vec2f origin=anchor(stock.alignment,target.w(),target.h());
            const float x=target.l+origin.x*(1.f-pressFactor);
            const float y=target.t+origin.y*(1.f-pressFactor);
            target={x,y,x+target.w()*pressFactor,y+target.h()*pressFactor};
        }
        place(button,target,stock);
    }
}
// Every native layout starts from untouched geometry, even when invoked repeatedly
// from inventory dragging. Never capture the result of our previous transform.
void updateTouch() {
    if (applying) return;
    applying = true;
    std::array<Entity*, 4> buttons;
    if (controlEntities(buttons)) for (Entity* e : buttons) restore(e);
    n.updateTouch();
    if (world()) {
        if (controlEntities(buttons)) for (Entity* e : buttons) {
            Geometry& g = remember(e); g.p = vec(e, "pos2d");
        }
        applyControls();
    }
    applying = false;
}

void resizeControl(uint32_t key,bool pressed,const std::string& source) {
    int index=-1;
    switch (key) {
    case 0x7a126: index=0; break;
    case 0x7a127: index=1; break;
    case 0x7a124: // general jump
    case 0x7a158: // JumpButton's advanced virtual key
        if (source.empty() || source==kControls[2]) index=2;
        break;
    case 0x7a12e: index=3; break;
    }
    std::array<Entity*,4> buttons;
    const bool managed=index>=0 && ready && world() && controlEntities(buttons);
    if (managed) for (Entity* button:buttons) remember(button);
    n.resizeControl(key,pressed,source);
    if (managed) {
        set(buttons[index],"qolBrowserControlPressed",Variant(uint32_t(pressed)));
        if (!editor && (enabled() || !loadTuning().is_default())) applyControls();
    }
}

// Keep each handle's native drag component, alignment and current position.
void styleHandle(Entity* e, bool on) {
    if (!e) return;
    EntityComponent* render = n.component(e,"OverlayRender",false);
    if (!render) return;
    Variant* file = render->GetVar("fileName");
    Variant* original = e->GetVar("qolBrowserHandleFile");
    if (!on && original->GetType()==Variant::TYPE_UNUSED) return;
    if (original->GetType()==Variant::TYPE_UNUSED) set(original,*file);
    Geometry& stock = remember(e);
    const std::string art = on ? std::string(kHorizontal) : original->GetString();
    if (file->GetString()!=art) {
        set(file, Variant(art));
        // Refresh the actual surface through the renderer, including overlays
        // whose filename variable was initialized without a live observer.
        n.reloadOverlay(render,file);
    }
    if (on) {
        const int ppi=gt::original_device_ppi(static_cast<int>(width()),static_cast<int>(height()),false);
        int target=(width()>480 || height()>480)?120:163;
        if ((width()==320 && height()==240) || (width()==240 && height()==320)) target=160;
        const float factor=1.f+.5f*(static_cast<float>(ppi)/target-1.f);
        scale(e,CL_Vec2f(factor,factor));
        size(e,88*factor,25*factor);
        const bool console=e->GetName()=="ConsoleGrab";
        set(e,"touchPadding",Variant(Rectf(5,10,5,console?10.f:0.f)));
        if (!console && e->GetParent()) {
            const Box parent=box(e->GetParent());
            screenPos(e,width()*.5f,parent.t+25*factor*.1f);
        }
    } else {
        scale(e,stock.scale);
        size(e,stock.s.x,stock.s.y);
        set(e,"touchPadding",Variant(stock.padding));
        if (e->GetName()=="InventoryGrab") pos(e,stock.p.x,stock.p.y);
    }
}

EntityComponent* activeBackpackOverlay = nullptr;
void* horizontalBackpackSurface=nullptr;

bool contains(const Box& b, CL_Vec2f p) { return p.x>=b.l && p.x<=b.r && p.y>=b.t && p.y<=b.b; }
bool intersects(const Box& a,const Box& b) {
    return a.l<b.r && b.l<a.r && a.t<b.b && b.t<a.b;
}
bool overlapEnabled() {
    return ready && !editor && pref(kOverlapChat)->GetUINT32()==1;
}
struct ChatBounds {
    std::array<Box,3> boxes{};
    unsigned count=0;
};
ChatBounds visibleChatBounds() {
    ChatBounds bounds;
    for (const char* name:{"LogRectBG","ConsoleInputBG","ConsoleGrab"}) {
        if (Entity* chat=find(name)) if (shown(chat)) bounds.boxes[bounds.count++]=box(chat);
    }
    return bounds;
}
template<class Predicate>
bool meetsChat(const ChatBounds& bounds,Predicate hit) {
    return std::any_of(bounds.boxes.begin(),bounds.boxes.begin()+bounds.count,hit);
}

struct ControlDraw {
    EntityComponent* renderer=nullptr;
    CL_Vec2f parentOffset;
    bool queued=false;
};
std::array<ControlDraw,kMaxControls> controlDraws{};
ControlDraw panelHandleDraw{};
EntityComponent* panelHandleOverlay=nullptr;
bool collectingControlDraws=false;

bool localPickerOpen() {
    return localPreviewDialog && world() && find("GenericDialog")==localPreviewDialog;
}

void beginControlDraw(VariantList*) {
    controlDraws={};
    panelHandleDraw={panelHandleOverlay,{},false};
    collectingControlDraws=false;
    std::array<Entity*,4> buttons;
    const bool picker=localPickerOpen();
    const bool defer=picker || overlapEnabled();
    if (!defer && runtimeControls.empty()) return;
    if (!world() || !controlEntities(buttons)) {
        for (const RuntimeControl& control:runtimeControls) set(control.entity,"visible",Variant(uint32_t(0)));
        return;
    }
    const bool menu=editor || (!picker && menuOpen());
    const ChatBounds chatBounds=picker ? ChatBounds{} : visibleChatBounds();
    auto collect=[&](Entity* button,size_t i) {
        if (menu || !defer || !shown(button)) return;
        const Box bounds=box(button);
        if (picker || meetsChat(chatBounds,[&](const Box& chat) { return intersects(bounds,chat); })) {
            controlDraws[i].renderer=n.component(button,"OverlayRender",false);
            collectingControlDraws|=controlDraws[i].renderer!=nullptr;
        }
    };
    for (size_t i=0;i<buttons.size();++i) collect(buttons[i],i);

    // Take resting opacity from idle movement controls. Punch's animation
    // must never change Build's appearance.
    float idleOpacity=1.f;
    bool foundIdle=false;
    for (int key:{kLeft,kRight,kJump}) {
        Entity* button=buttons[key];
        if (!shown(button) || button->GetVar("qolBrowserControlPressed")->GetUINT32()) continue;
        const Variant* value=button->GetVar("alpha");
        if (value->GetType()!=Variant::TYPE_FLOAT) continue;
        idleOpacity=std::min(idleOpacity,value->GetFloat());
        foundIdle=true;
    }
    if (foundIdle) buildIdleOpacity=idleOpacity;
    for (size_t i=0;i<runtimeControls.size();++i) {
        const RuntimeControl& control=runtimeControls[i];
        if (!control.entity) continue;
        const int kind=control.layout.kind;
        set(control.entity,"visible",Variant(uint32_t(!menu && runtimeControlShown(buttons,kind))));
        if (kind==kBuild) {
            set(control.entity,"alpha",Variant(buildOpacity(buildIdleOpacity,control.finger>=0)));
        } else {
            const Variant* alpha=buttons[kind]->GetVar("alpha");
            set(control.entity,"alpha",Variant(alpha->GetType()==Variant::TYPE_FLOAT ? alpha->GetFloat() : 1.f));
        }
        collect(control.entity,i+buttons.size());
    }
}
#ifdef __ANDROID__
void drawBuildFallback(const Box& box,float opacity) {
    // The usual path draws a single texture. Keep a drawn icon available
    // while Android is recovering its rendering resources.
    CL_Vec2f zero(0.f,0.f);
    auto draw=[&](float l,float t,float r,float b,uint32_t color) {
        const Rectf rect(box.l+l*box.w(),box.t+t*box.h(),box.l+r*box.w(),box.t+b*box.h());
        const auto alpha=static_cast<uint32_t>((color&0xff)*opacity);
        real::DrawFilledRect(rect,(color&0xffffff00u)|alpha,0.f,&zero);
    };
    const auto& palette=buildArtPalette();
    constexpr int bands=96;
    for (int i=0;i<bands;++i) {
        const float y=(i+.5f)/bands-.5f;
        const float outer=std::sqrt(.25f-y*y)*.92f;
        const float inner=y*y<.217f ? std::sqrt(.217f-y*y)*.92f : 0.f;
        const float t=.04f+.92f*i/bands,b=.04f+.92f*(i+1)/bands;
        draw(.5f-outer,t,.5f-inner,b,palette.ink);
        if (inner>0) draw(.5f-inner,t,.5f+inner,b,palette.fill);
        draw(.5f+inner,t,.5f+outer,b,palette.ink);
    }
    auto brickRect=[&](int l,int t,int r,int b,uint32_t color) {
        const float edge=kBuildArtEdge;
        draw(l/edge,t/edge,r/edge,b/edge,color);
    };
    for (const BrickBounds& brick:kBuildBricks)
        brickRect(brick.left,brick.top,brick.right,brick.bottom,palette.ink);
}
#endif

void drawControlOverlay(EntityComponent* component,VariantList* args) {
#ifndef __ANDROID__
    n.drawOverlay(component,args);
#else
    if (!buildArtRenderers.count(component)) {
        n.drawOverlay(component,args);
        return;
    }
    Entity* entity=component->GetParent();
    if (!shown(entity)) return;
    const Box bounds=box(entity);
    if (bounds.w()<=0 || bounds.h()<=0) return;
    const Variant* alpha=entity->GetVar("alpha");
    const float opacity=alpha->GetType()==Variant::TYPE_FLOAT ?
        std::max(0.f,std::min(1.f,alpha->GetFloat())) : 1.f;
    if (auto* surface=buildArtSurface()) {
        CL_Vec2f scale(bounds.w()/surface->GetWidth(),bounds.h()/surface->GetHeight());
        surface->BlitScaledAnim(bounds.l,bounds.t,0,0,&scale,ALIGNMENT_UPPER_LEFT,
                               0xffffff00u|static_cast<uint32_t>(255.f*opacity),
                               0.f,CL_Vec2f(0.f,0.f),false,false,real::g_globalBatcher);
    } else {
        drawBuildFallback(bounds,opacity);
    }
#endif
}

void replayOverlay(const ControlDraw& draw) {
    VariantList args;
    args.Get(0).Set(draw.parentOffset);
    drawControlOverlay(draw.renderer,&args);
}
void endControlDraw(VariantList*) {
    // BaseApp dispatches render before flushing its batch. Replay the native
    // sprite draws that need to sit over chat, and the handle over a panel.
    if (panelHandleDraw.queued && panelHandleDraw.renderer==panelHandleOverlay)
        replayOverlay(panelHandleDraw);
    panelHandleDraw={};
    if (collectingControlDraws) {
        collectingControlDraws=false;
        std::array<Entity*,4> buttons;
        if (controlEntities(buttons)) {
            auto replay=[&](Entity* button,size_t i) {
                const ControlDraw& draw=controlDraws[i];
                if (button && draw.queued && n.component(button,"OverlayRender",false)==draw.renderer)
                    replayOverlay(draw);
            };
            for (size_t i=0;i<buttons.size();++i) replay(buttons[i],i);
            for (size_t i=0;i<runtimeControls.size();++i) replay(runtimeControls[i].entity,i+buttons.size());
        }
    }
    if (weatherFirstFrame!=kNoWeatherRequest) {
        markWeatherStatus(weatherFirstFrame,"first render signal reached");
        weatherFirstFrame=kNoWeatherRequest;
    }
}

void drawOverlay(EntityComponent* component,VariantList* args) {
    if (editor && !editor->closing && component &&
        std::find(editor->gameplayRenderers.begin(),editor->gameplayRenderers.end(),component)
            !=editor->gameplayRenderers.end()) return;
    if (component && component==panelHandleDraw.renderer && args &&
        args->Get(0).GetType()==Variant::TYPE_VECTOR2) {
        panelHandleDraw.parentOffset=args->Get(0).GetVector2();
        panelHandleDraw.queued=true;
        return;
    }
    if (collectingControlDraws && component && args) {
        for (ControlDraw& draw:controlDraws) if (component==draw.renderer) {
            if (args->Get(0).GetType()!=Variant::TYPE_VECTOR2) break;
            draw.parentOffset=args->Get(0).GetVector2();
            draw.queued=true;
            return;
        }
    }
    if (component && component==activeBackpackOverlay) {
        // The native renderer draws the SurfaceAnim at +0xd8. A filename
        // property alone does not establish which surface it will draw.
        void* activeSurface;
        std::memcpy(&activeSurface,reinterpret_cast<const unsigned char*>(component)+0xd8,
                    sizeof(activeSurface));
        if (!horizontalBackpackSurface || horizontalBackpackSurface!=activeSurface) {
            horizontalBackpackSurface=n.surface(n.resources(),kHorizontal,true);
            if (horizontalBackpackSurface && horizontalBackpackSurface!=activeSurface)
                n.setSurface(component,horizontalBackpackSurface,false);
        }
    }
    drawControlOverlay(component,args);
}

float browserLogScale() {
    // hud.cpp::get_log_text_scale, including its 2500-wide threshold. 4.03's
    // native routine uses 2300 and adds a 3600->2.0 override; those are different.
    const int W=static_cast<int>(width()),H=static_cast<int>(height());
    const int ppi=gt::original_device_ppi(W,H,false);
    bool tablet=(W>1023 || H>1023) && ppi<=273;
    float s=n.enforceFont(0,1.f,tablet?30.f:20.f);
    bool tiny=ppi>400 || (W==1794 && H==1080) || (W==1080 && H==1794) ||
        (W==1920 && H==1200) || (W==1200 && H==1920) || (W==1920 && H==1080) || (W==1080 && H==1920);
    if (tiny) s=1.25f;
    if (width()>2500.f) s=1.6f;
    return s;
}
float logScale() { return enabled() ? browserLogScale() : n.logScale(); }
Entity* laidOutChatInput=nullptr;
void resizeBrowserLog(Entity* grab,Entity* rect) {
    if (!grab || !rect) return;
    const float G=info(0xa0);
    const CL_Vec2f gp=vec(grab,"pos2d");
    float bottom=gp.y;
    laidOutChatInput=find("ConsoleInputBG");
    if (Entity* input=laidOutChatInput) {
        const float h=vec(input,"size2d").y;
        bottom-=h;size(input,G,h);screenTopLeft(input,0,bottom);
        if (Entity* scroll=find("ChatTextScroll",input)) {
            remember(scroll);
            // Move the clipping edge as well, so it cannot hide the first glyph.
            screenTopLeft(scroll,box(input).l,box(scroll).t);
        }
        if (Entity* field=find("ConsoleInputBox",input)) {
            size(field,std::max(1.f,G-std::trunc(width()*25)/1024.f),vec(field,"size2d").y);
            // 4.03 puts the field inside ChatTextScroll. Position within the
            // input border, so that scroll's inset isn't counted a second time.
            screenTopLeft(field,box(input).l+8,box(field).t);
        }
    }
    float h=std::max(21.f,bottom),top=bottom-h;
    size(rect,G,h);screenTopLeft(rect,0,top);
    if (Entity* console=find("ConsoleLog")) {
        size(console,std::max(1.f,G-28),std::max(1.f,h-20));
        screenTopLeft(console,10,top+10);
    }
    if (Entity* scroller=find("LogScroller")) {
        pos(scroller,0,0);size(scroller,std::max(1.f,G-28),std::max(1.f,h-20));
    }
    if (n.lastLogY) *n.lastLogY=bottom;
    info(0xb0)=gp.y;
    // Browser coupling only at a real collision. A normal chat drag must not
    // reset, restyle from, or otherwise reposition the backpack handle.
    if (Entity* items=world() && find("InventoryBGMenu") ? find("ItemsParent") : nullptr) {
        CL_Vec2f ip=vec(items,"pos2d");
        const float limit=gp.y+2*vec(grab,"size2d").y;
        if (ip.y<limit) pos(items,ip.x,limit);
    }
}
enum class ChatScreen { Other, World, WorldSelect, Connection };
bool chatStyled=false, chatDirty=true, layingOutChat=false;
ChatScreen styledChatScreen=ChatScreen::Other;
bool connecting=false;
float connectionHeight=-1.f;
float worldSelectLogHeight() {
    // PrepareMenusForWorldSelect reads the native small HUD log height.
    const float small=info(0x9c);
    return small>0.f && small<height() ? small : height()*.16f;
}
void hideWorldSelectHandle(Entity* grab) {
    if (shown(grab) || !grab->GetVar("disabled")->GetUINT32())
        real::DisableAllButtonsEntity(grab,true);
    set(grab,"alpha",Variant(0.f));
}
struct ChatDrag {
    Entity* grab=nullptr;
    unsigned finger=0;
    CL_Vec2f start;
    float startHeight=0;
    bool moved=false, wasCollapsed=false;
} chatDrag;

struct PanelChat {
    Entity* dialog=nullptr;
    bool active=false;
    float before=-1.f, height=0, alpha=1;
} panelChat;
bool creatingPanel=false, menuChatSession=false, nativePanelChat=false;
bool menuRespawnPending=false;
Entity* layoutSwitchGrab=nullptr;
float layoutSwitchHeight=0;
struct ChatComposer {
    Entity* input=nullptr;
    Entity* grab=nullptr;
    float lift=0;
    bool preserveOnClose=false;
} chatComposer;
int pauseChatFinger=-1;
Entity* animatedChatGrab=nullptr;
float animatedChatHeight=0;
const std::string kChatPosition="pos2d", kChatInterpolator="ic_pos2d";

void animateChat(Entity* grab,float fraction) {
    animatedChatGrab=grab;
    animatedChatHeight=fraction;
    // The native HideMenus and ShowMenus use this 500 ms position morph.
    const CL_Vec2f target(width()*.5f,height()*fraction);
    n.morph(grab,kChatPosition,target,500,1,0);
}
void capturePanelHeight() {
    if (!ready || menuChatSession || panelChat.dialog || creatingPanel) return;
    panelChat.before=-1.f;
    if (Entity* grab=find("ConsoleGrab"))
        panelChat.before=animatedChatGrab==grab ? animatedChatHeight : vec(grab,"pos2d").y/height();
}
void beginPanelChat(Entity* grab,bool collapse=true) {
    if (panelChat.active || !grab) return;
    if (panelChat.before<0) panelChat.before=vec(grab,"pos2d").y/height();
    panelChat.alpha=grab->GetVar("alpha")->GetFloat();
    panelChat.height=collapse ? 0.f : vec(grab,"pos2d").y/height();
    panelChat.active=true;
    chatDrag={};
    if (collapse) animateChat(grab,0);
}
void finishPanelChat(bool webChat) {
    if (!panelChat.active) return;
    panelChat.active=false;
    chatDrag={};
    if (Entity* grab=find("ConsoleGrab")) {
        if (!connecting) set(grab,"alpha",Variant(panelChat.alpha));
        if (webChat) {
            if (connecting) connectionHeight=panelChat.before;
            animateChat(grab,panelChat.before);
        } else if (animatedChatGrab==grab) {
            animatedChatGrab=nullptr;
        }
    }
}
Entity* dialogMenu(Entity* parent,const std::string& name) {
    capturePanelHeight();
    const bool wasCreating=creatingPanel;
    creatingPanel=true;
    Entity* dialog=n.dialogMenu(parent,name);
    creatingPanel=wasCreating;
    if (dialog) {
        panelChat.dialog=dialog;
        dialog->sig_onRemoved.connect([](Entity* removed) {
            if (panelChat.dialog==removed) {
                panelChat.dialog=nullptr;
                if (!panelChat.active) chatDrag={};
            }
        });
        if (enabled() && panelChatEnabled()) beginPanelChat(find("ConsoleGrab"));
    }
    return dialog;
}
bool menuPanelOpen() {
    return menuChatSession && (editor || find("PauseMenu") || find("OptionsMenu") || find("OptionsPage"));
}
void beginMenuChat(Entity* menu) {
    if (!menu || !ready) return;
    menuChatSession=true;
    if (enabled() && panelChatEnabled()) beginPanelChat(find("ConsoleGrab"));
}
Entity* pauseMenu(Entity* parent) {
    capturePanelHeight();
    const bool wasCreating=creatingPanel;
    creatingPanel=true;
    Entity* menu=n.pauseMenu(parent);
    creatingPanel=wasCreating;
    beginMenuChat(menu);
    return menu;
}
Entity* optionsMenu(Entity* parent,bool fromMainMenu) {
    capturePanelHeight();
    const bool wasCreating=creatingPanel;
    creatingPanel=true;
    Entity* menu=n.optionsMenu(parent,fromMainMenu);
    creatingPanel=wasCreating;
    beginMenuChat(menu);
    return menu;
}
constexpr uint32_t kPickerPanelColor=0x9f7d27a0u;
constexpr uint32_t kDialogButtonColor=0xccb887ffu;
constexpr uint32_t kMusicDeleteColor=MAKE_RGBA(173,40,54,255);
// Native 4.03 AddEndDialog cancel/Back style.
constexpr uint32_t kDialogCancelColor=0x04ccfdffu;
constexpr int kBlueItemBox=0, kGreenItemBox=3;

struct PreviewCameraBlend {
    const void* world=nullptr;
    std::chrono::steady_clock::time_point lastUpdate{};
    float weight=0.f;

    float shift(const void* currentWorld,bool active,float avatarX,float viewWidth,
                std::chrono::steady_clock::time_point now) {
        if (world!=currentWorld) {
            world=currentWorld;
            lastUpdate=now;
            weight=0.f;
        }
        const float elapsed=std::chrono::duration<float>(now-lastUpdate).count();
        lastUpdate=now;
        const float target=active ? 1.f : 0.f;
        weight+=(target-weight)*(1.f-std::exp(-std::min(elapsed,.05f)/.08f));
        if (std::abs(target-weight)<.005f) weight=target;
        return weight*std::max(0.f,avatarX-viewWidth*.25f);
    }
} previewCamera;

void fadePickerTree(Entity* entity,bool opening,unsigned duration) {
    // Native render components read their own alpha. Retain each widget's
    // resting opacity, including the wardrobe selection or an invisible hitbox.
    if (Variant* alpha=entity->GetShared()->GetVarIfExists("alpha")) {
        if (alpha->GetType()==Variant::TYPE_FLOAT && alpha->GetFloat()>0.f) {
            const float target=opening ? alpha->GetFloat() : 0.f;
            if (opening) set(alpha,Variant(0.f));
            n.morphFloat(entity,"alpha",target,duration,1,0);
        } else if (!opening) {
            n.removeComponent(entity,"ic_alpha");
        }
    }
    for (Entity* child:*entity->GetChildren()) fadePickerTree(child,opening,duration);
}

void animatePickerPanel(Entity* panel,bool opening) {
    const float lift=-height()*.025f;
    const unsigned duration=opening ? 350 : 450;
    if (opening) pos(panel,0,lift);
    n.morph(panel,"pos2d",CL_Vec2f(0,opening ? 0.f : lift),duration,1,0);
    fadePickerTree(panel,opening,duration);
}

void killDialog(Entity* child,bool cancel,bool send) {
    Entity* dialog=panelChat.dialog;
    const bool local=isInPreviewDialog(child) || (!child && localPreviewDialog && find("GenericDialog")==localPreviewDialog);
    const bool previousTransition=localPreviewTransition;
    localPreviewTransition=local || previousTransition;
    if (local && find("GenericDialog")==localPreviewDialog)
        if (Entity* panel=find("QolPickerPanel",localPreviewDialog)) animatePickerPanel(panel,false);
    n.killDialog(child,cancel,send && !local);
    localPreviewTransition=previousTransition;
    // Replace the native chat target while the dialog is still animating out.
    if (dialog && (panelChat.dialog!=dialog || find("GenericDialog")!=dialog)) {
        if (panelChat.dialog==dialog) {
            panelChat.dialog=nullptr;
            if (!panelChat.active) chatDrag={};
        }
        if (!panelChat.dialog && !menuPanelOpen()) finishPanelChat(enabled() && panelChatEnabled());
    }
}
size_t wardrobePageCount() {
    if (punchEffectsDialog)
        return (game::local_wardrobe::kLastPreviewEffect+kEffectPageSize)/kEffectPageSize;
    if (wardrobeSlot<0) return 0;
    return (wardrobeCatalog[wardrobeSlot].size()+kWardrobePageSize-1)/kWardrobePageSize;
}

template<class Callback> void forEachWardrobeRow(Callback visit) {
    if (wardrobeSlot<0) return;
    const auto& items=wardrobeCatalog[wardrobeSlot];
    size_t start=wardrobePage*kWardrobePageSize;
    for (size_t i=start;i<items.size() && i-start<kWardrobePageSize;++i) visit(items[i]);
}

std::string wardrobeLabel(const game::local_wardrobe::Choice& item) {
    return (n.wardrobeSelected(item.id) ? "`2" : "`o")+item.name+"`o";
}

template<class Callback> void forEachPunchEffect(Callback visit) {
    const size_t start=wardrobePage*kEffectPageSize;
    for (size_t i=start;i<=game::local_wardrobe::kLastPreviewEffect && i-start<kEffectPageSize;++i)
        visit(static_cast<int>(i));
}

std::string punchEffectLabel(int id) {
    char number[16];
    ::snprintf(number,sizeof(number),"%d",id);
    std::string label=number;
    switch (id) {
        case 0: label+=" - Fist"; break;
        case 1: label+=" - Eye laser"; break;
        case 6: label+=" - Dragon flame"; break;
        case 29: label+=" - Sword slash"; break;
        case 30: label+=" - Claw slash"; break;
        case 31: label+=" - Cosmic Unicorn projectile"; break;
        case 39: label+=" - Burning eyes"; break;
        case 40: label+=" - Lightning bolts"; break;
        case 41: label+=" - Marshmallow Basket peck"; break;
        case 43: label+=" - Katana slash"; break;
        case 53: label+=" - Tennis ball"; break;
        case 57: label+=" - Fire Hose"; break;
        case 58: label+=" - Soul Orb"; break;
        case 61: label+=" - Magic Carrot"; break;
        case 67: label+=" - Pinata Pal candy"; break;
        case 70: label+=" - Mini-Peng slash"; break;
    }
    return label;
}

void updateWardrobeGrid(Entity* dialog) {
    Entity* detail=find("QolWardrobeDetail",dialog);
    std::string label="`oTap an item to preview it";
    forEachWardrobeRow([&](const game::local_wardrobe::Choice& item) {
        if (Entity* hit=find("_button_"+previewButtonId("items",item.id),dialog)) {
            if (Entity* icon=find("WardrobeIcon",hit->GetParent()))
                if (auto* render=n.component(icon,"ItemRender",false))
                    n.setItemFrame(render,item.id,1,n.wardrobeSelected(item.id) ? kGreenItemBox : kBlueItemBox);
        }
        if (lastWardrobeItem==item.id) label=wardrobeLabel(item);
    });
    if (detail) n.setText(detail,label);
}

void selectDialogButton(VariantList* args);

void pickerHit(Entity* parent,const std::string& name,float w,float h) {
    Entity* hit=real::CreateTextButtonEntity(parent,name,0,0,"",false,0,"",false,"",true,false);
    if (!hit) return;
    set(hit,"alignment",Variant(uint32_t(ALIGNMENT_UPPER_LEFT)));
    set(hit,"touchPadding",Variant(Rectf(0,0,0,0)));
    size(hit,w,h);
    hit->GetFunction("OnButtonSelected")->sig_function.connect(&selectDialogButton);
}

enum class ButtonSize { Label, Cell, Flow };

float pickerButton(Entity* parent,const std::string& name,const std::string& text,
                   float x,float y,float w,float h,bool active=false,ButtonSize buttonSize=ButtonSize::Label,
                   float uniformScale=0.f,uint32_t backgroundColor=0) {
    const bool cancel=name=="button_cancel";
    const std::string label=cancel ? text : (active ? "`2" : "`o")+text+"`o";
    Entity* button=real::CreateTextButtonEntity(parent,name,0,0,label,false,0,"",false,"",true,false);
    if (!button) return 0.f;
    constexpr unsigned font=1;
    float fs=uniformScale>0.f ? uniformScale : n.enforceFont(font,1.f,15.6f);
    const float pad=std::min(height()*.008f,w*.10f);
    real::SetupTextEntity(button,font,fs);
    CL_Vec2f measured=vec(button,"size2d");
    const float fit=std::min({1.f,(w-2*pad)/std::max(1.f,measured.x),
                              h*.59f/std::max(1.f,measured.y)});
    if (uniformScale<=0.f && fit<1.f) {
        fs*=fit;
        real::SetupTextEntity(button,font,fs);
        measured=vec(button,"size2d");
    }
    if (buttonSize==ButtonSize::Flow) w=std::min(w,measured.x+2*pad);
    const float insetX=std::max(0.f,(w-measured.x)*.5f);
    // RTFont's measured height includes the offset above the visible glyphs.
    const float insetY=std::max(0.f,h*.5f-measured.y*.61f);
    set(button,"alignment",Variant(uint32_t(ALIGNMENT_UPPER_LEFT)));
    pos(button,x+insetX,y+insetY);
    SetTextShadowColor(button,150);
    const uint32_t tint=backgroundColor?backgroundColor:(cancel?kDialogCancelColor:kDialogButtonColor);
    real::AddBMPRectAroundEntity(button,tint,tint,pad,true,fs,font,false);
    if (Entity* background=find("BGRect"+name,parent)) {
        const float bgW=buttonSize==ButtonSize::Cell ? w : std::min(w,measured.x+2*pad);
        const float bgH=buttonSize!=ButtonSize::Label ? h : std::min(h,std::max(h*.72f,measured.y+1.8f*pad));
        pos(background,x+(w-bgW)*.5f,y+(h-bgH)*.5f);
        size(background,bgW,bgH);
    }
    set(button,"touchPadding",Variant(Rectf(insetX,insetY,insetX,std::max(0.f,h-insetY-measured.y))));
    button->GetFunction("OnButtonSelected")->sig_function.connect(&selectDialogButton);
    return w;
}

void pickerCheckbox(Entity* parent,const char* key,float x,float y,unsigned font,float fs) {
    Entity* check=n.createCheckBox(parent,key,"Keep across worlds and relogs",x,y,
                                   keepPreview(key),font,fs,false,"",false,"");
    if (!check) return;
    check->GetFunction("OnButtonSelected")->sig_function.connect([key,check](VariantList*) {
        const bool checked=check->GetVar("checked")->GetUINT32()==1;
        if (key==kKeepItems) changeKeepItems(checked);
        else changeKeepWeather(checked);
    });
}

Entity* pickerPanel(Entity* dialog,float x,float y,float w,float h) {
    Entity* scroll=find("scroll",dialog);
    // Keep the shell for native dialog input and closure. Draw the picker
    // outside its clip component and with its own correctly sized backdrop.
    if (scroll) {
        real::DisableAllButtonsEntity(scroll,true);
        set(scroll,"alpha",Variant(0.f));
    }
    Entity* panel=n.rect(dialog,CL_Vec2f(0,0),CL_Vec2f(w,h),kPickerPanelColor,0);
    if (!panel) return nullptr;
    n.setName(panel,"QolPickerPanel");
    if (auto* render=n.component(panel,"RectRender",false)) {
        set(render->GetVar("bmpBorderFileName"),Variant(std::string("game/gui_box_white.rttex")));
        set(render->GetVar("borderColor"),Variant(kDialogButtonColor));
    }
    n.removeComponent(dialog,"RectRender");
    n.removeComponent(dialog,"ic_size2d");
    size(dialog,w,h);
    screenTopLeft(dialog,x,y);
    return panel;
}

void layoutWardrobeGrid(Entity* dialog) {
    const float W=width(), H=height(), pad=H*.021f, gap=H*.009f;
    const float panelW=W*.5f-pad, panelH=H*.69f;
    Entity* panel=pickerPanel(dialog,W*.5f,H*.095f,panelW,panelH);
    if (!panel) return;
    const float innerW=panelW-2*pad, row=H*.059f;
    const float gridY=pad+row+gap;
    const float gridH=panelH-gridY-3*row-2*pad;

    unsigned font=1;
    float fs=1.f;
    real::GetFontAndScaleToFitThisLinesPerScreenY(font,fs,29.f);
    const size_t tabCount=wardrobeCatalog.size();
    const float tabW=(innerW-gap*(tabCount-1))/tabCount;
    for (size_t col=0;col<tabCount;++col)
        pickerButton(panel,"_button_"+previewButtonId("items_slot",col),kWardrobeSlots[col],
                     pad+col*(tabW+gap),pad,tabW,row,static_cast<int>(col)==wardrobeSlot,ButtonSize::Cell);

    const float cell=std::min((innerW-gap*(kWardrobeColumns-1))/kWardrobeColumns,
                              (gridH-gap*(kWardrobeRows-1))/kWardrobeRows);
    const float gridLeft=pad+(innerW-kWardrobeColumns*cell-(kWardrobeColumns-1)*gap)*.5f;
    size_t index=0;
    const auto addItem=[&](int id) {
        const float x=gridLeft+(index%kWardrobeColumns)*(cell+gap);
        const float y=gridY+(index/kWardrobeColumns)*(cell+gap);
        if (Entity* holder=n.rect(panel,CL_Vec2f(x,y),CL_Vec2f(cell,cell),0,0)) {
            if (Entity* icon=n.wardrobeIcon(holder,id)) {
                n.setName(icon,"WardrobeIcon");
                place(icon,box(holder),read(icon));
            }
            pickerHit(holder,"_button_"+previewButtonId("items",id),cell,cell);
        }
        ++index;
    };
    forEachWardrobeRow([&](const auto& item) { addItem(item.id); });
    const float detailY=gridY+gridH+gap;
    if (Entity* detail=real::CreateTextLabelEntity(panel,"QolWardrobeDetail",
                                                  pad,detailY,"`oTap an item to preview it"))
        real::SetupTextEntity(detail,1,std::min(n.enforceFont(1,1.f,15.6f),fs*1.15f));
    pickerCheckbox(panel,kKeepItems,pad,detailY+row,font,fs*.93f);

    const float footer=panelH-pad-row, w=(innerW-3*gap)/4.f;
    const std::string prefix="_button_qol_items_";
    const auto page=wardrobePage;
    const auto pages=wardrobePageCount();
    pickerButton(panel,prefix+"reset","Reset",pad,footer,w,row,false,ButtonSize::Cell);
    if (page>0)
        pickerButton(panel,prefix+"previous","Previous",pad+w+gap,footer,w,row,false,ButtonSize::Cell);
    if (page+1<pages)
        pickerButton(panel,prefix+"next","Next",pad+2*(w+gap),footer,w,row,false,ButtonSize::Cell);
    pickerButton(panel,"button_cancel","Close",pad+3*(w+gap),footer,w,row,false,ButtonSize::Cell);
    updateWardrobeGrid(dialog);
}

void layoutEffectsGrid(Entity* dialog) {
    const float W=width(), H=height(), pad=H*.021f, gap=H*.003f;
    const float panelW=W*.5f-pad, panelH=H*.59f, row=H*.059f;
    Entity* panel=pickerPanel(dialog,W*.5f,H*.095f,panelW,panelH);
    if (!panel) return;
    const size_t pages=wardrobePageCount();
    char heading[64];
    ::snprintf(heading,sizeof(heading),"`oPunch effects  %zu / %zu",wardrobePage+1,pages);
    if (Entity* title=real::CreateTextLabelEntity(panel,"EffectsTitle",pad,pad,heading))
        real::SetupTextEntity(title,1,n.enforceFont(1,1.f,15.6f));

    const float innerW=panelW-2*pad, gridY=pad+row+gap;
    const float h=(panelH-pad-row-gridY-kEffectRows*gap)/kEffectRows;
    const float resetW=(innerW-3*gap)*.38f;
    const float footerW=(innerW-resetW-3*gap)/3.f;
    float scale=n.enforceFont(1,1.f,15.6f);
    if (Entity* measure=real::CreateTextLabelEntity(panel,"EffectsMeasure",0,0,punchEffectLabel(31))) {
        real::SetupTextEntity(measure,1,scale);
        const auto body=vec(measure,"size2d");
        n.setText(measure,"Use outfit's punch");
        real::SetupTextEntity(measure,1,scale);
        const auto reset=vec(measure,"size2d");
        scale*=std::min({1.f, (innerW-H*.016f)/std::max(1.f,body.x), h*.59f/std::max(1.f,body.y),
                         (resetW-H*.016f)/std::max(1.f,reset.x), row*.59f/std::max(1.f,reset.y)});
        n.remove(panel,measure,true);
    }
    float x=0.f, y=gridY;
    unsigned buttonsInRow=0;
    forEachPunchEffect([&](int effect) {
        Entity* cell=n.rect(panel,CL_Vec2f(0,0),CL_Vec2f(innerW,h),0,0);
        if (!cell) return;
        n.setName(cell,"QolEffectCell");
        const float w=pickerButton(cell,"_button_"+previewButtonId("effects",effect),punchEffectLabel(effect),
                                   0,0,innerW,h,n.selectedPunchEffect()==effect,ButtonSize::Flow,scale);
        if (buttonsInRow==8 || (x>0.f && x+w>innerW+.01f)) {
            x=0.f;
            y+=h+gap;
            buttonsInRow=0;
        }
        pos(cell,pad+x,y);
        size(cell,w,h);
        x+=w+gap;
        ++buttonsInRow;
    });

    const float footer=y+h+H*.015f;
    const float fittedH=footer+row+pad;
    size(panel,panelW,fittedH);
    size(dialog,panelW,fittedH);
    screenTopLeft(dialog,W*.5f,H*.095f);
    pickerButton(panel,"_button_qol_effects_reset","Use outfit's punch",pad,footer,resetW,row,false,ButtonSize::Label,scale);
    if (wardrobePage>0)
        pickerButton(panel,"_button_qol_items_previous","Previous",pad+resetW+gap,footer,footerW,row,false,ButtonSize::Label,scale);
    if (wardrobePage+1<pages)
        pickerButton(panel,"_button_qol_items_next","Next",pad+resetW+footerW+2*gap,footer,footerW,row,false,ButtonSize::Label,scale);
    pickerButton(panel,"button_cancel","Close",pad+resetW+2*footerW+3*gap,footer,footerW,row,false,ButtonSize::Label,scale);
}

std::string weatherButtonLabel(const game::local_weather::Choice& weather) {
    return weatherField(weather.id) ? std::string(weather.name)+"..." : weather.name;
}

int selectedWeather() {
    const auto* current=real::GetApp()->GetGameLogic()->m_pWorld;
    void* renderer=n.worldRenderer();
    return appliedWeather.previewApplied && current==appliedWeather.world && renderer && renderer==appliedWeather.renderer &&
        n.weatherRevision(renderer,current)==appliedWeather.revision ? appliedWeather.id : kResetWeather;
}

void refreshWeatherSelection() {
    if (wardrobeDialog || musicDialog || weatherForm || !localPickerOpen()) return;
    const int active=selectedWeather();
    const size_t start=weatherPage*kWeatherPageSize;
    for (size_t i=start;i<kWeatherCount && i-start<kWeatherPageSize;++i) {
        const auto& weather=game::local_weather::kChoices[i];
        if (Entity* row=find("_button_"+previewButtonId("weather",weather.id),localPreviewDialog))
            n.setText(row,(active==weather.id ? "`2" : "`o")+weatherButtonLabel(weather)+"`o");
    }
}

void layoutWeatherGrid(Entity* dialog) {
    const float W=width(), H=height(), pad=H*.027f, gap=H*.013f, row=H*.071f;
    const float panelW=W*.78f, panelH=H*.70f;
    Entity* panel=pickerPanel(dialog,(W-panelW)*.5f,H*.085f,panelW,panelH);
    if (!panel) return;
    const float innerW=panelW-2*pad;
    const float gridY=pad+row*2.f+gap;
    unsigned font=1;
    float fs=1.f;
    real::GetFontAndScaleToFitThisLinesPerScreenY(font,fs,24.f);
    char heading[64];
    ::snprintf(heading,sizeof(heading),"Local weather  %u / %u",
               static_cast<unsigned>(weatherPage+1),static_cast<unsigned>(kWeatherPages));
    if (Entity* title=real::CreateTextLabelEntity(panel,"WeatherTitle",pad,pad,heading))
        real::SetupTextEntity(title,font,fs*1.2f);
    pickerCheckbox(panel,kKeepWeather,pad,pad+row,font,fs);
    const float w=(innerW-(kWeatherColumns-1)*gap)/kWeatherColumns;
    const float cellH=(panelH-gridY-row-2*pad-gap*(kWeatherRows-1))/kWeatherRows;
    const auto button=[&](const std::string& id,const std::string& label,float x,float y,float h,bool active=false) {
        pickerButton(panel,id,label,x,y,w,h,active,ButtonSize::Cell);
    };
    const size_t start=weatherPage*kWeatherPageSize;
    const int active=selectedWeather();
    for (size_t index=0;index<kWeatherPageSize && start+index<kWeatherCount;++index) {
        const auto& weather=game::local_weather::kChoices[start+index];
        const float x=pad+(index%kWeatherColumns)*(w+gap);
        const float y=gridY+(index/kWeatherColumns)*(cellH+gap);
        button("_button_"+previewButtonId("weather",weather.id),weatherButtonLabel(weather),x,y,cellH,weather.id==active);
    }
    const float footer=panelH-pad-row;
    button("_button_qol_weather_reset","Reset weather",pad,footer,row);
    if (weatherPage>0)
        button("_button_qol_weather_previous","Previous",pad+w+gap,footer,row);
    if (weatherPage+1<kWeatherPages)
        button("_button_qol_weather_next","Next",pad+2*(w+gap),footer,row);
    button("button_cancel","Close",pad+3*(w+gap),footer,row);
}

void changeWeatherView(int form,size_t page) {
    if (Entity* scroll=find("scroll_child",localPreviewDialog)) {
        weatherForm=form;
        weatherPage=page;
        changingWeatherView=true;
        requestWeather(kOpenWeatherDialog);
        killDialog(scroll,false,false);
    }
}

void changeWardrobePage(int slot,size_t page) {
    if (Entity* scroll=find("scroll_child",localPreviewDialog)) {
        wardrobeSlot=slot;
        wardrobePage=page;
        requestWardrobe(kShowWardrobePage);
        killDialog(scroll,false,false);
    }
}

void killChatInput(bool collapseLog);
bool localCommandReady() {
    if(find("ConsoleInputBG")||find("ConsoleInputBox")) {
        killChatInput(false);
        if(find("ConsoleInputBG")||find("ConsoleInputBox"))return false;
    }
    return true;
}
#ifdef __ANDROID__
void layoutMusicPanel(Entity* dialog);
void layoutTilesPanel(Entity* dialog);
#endif
void openLocalPreviewDialog(Entity* parent,const std::string& text,bool items,bool effects=false,bool music=false,bool tiles=false) {
    musicDialog=music;
#ifdef __ANDROID__
    tilesDialog=tiles;
#endif
    wardrobeDialog=items;
    punchEffectsDialog=effects;
    localPreviewTransition=true;
    creatingWeatherPicker=!items;
    localPreviewDialog=dialogMenu(parent,text);
    creatingWeatherPicker=false;
    localPreviewTransition=false;
    if (localPreviewDialog && items)
        wardrobeDialogWorld=real::GetApp()->GetGameLogic()->m_pWorld;
#ifdef __ANDROID__
    if (localPreviewDialog && tiles) layoutTilesPanel(localPreviewDialog);
    else if (localPreviewDialog && music) {
        // Native BPM editor uses the original dialog and scroll. Its text
        // field and all sibling background/focus entities stay together.
        if(musicHasForm() && musicForm!=MusicForm::Delete)
            set(localPreviewDialog,"color",Variant(kPickerPanelColor));
        else layoutMusicPanel(localPreviewDialog);
    } else
#endif
    if (localPreviewDialog && (!items && weatherForm)) {
        set(localPreviewDialog,"color",Variant(kPickerPanelColor));
    } else if (localPreviewDialog) {
        if (effects) layoutEffectsGrid(localPreviewDialog);
        else if (items) layoutWardrobeGrid(localPreviewDialog);
        else layoutWeatherGrid(localPreviewDialog);
    }
    if (localPreviewDialog)
        if (Entity* panel=find("QolPickerPanel",localPreviewDialog)) animatePickerPanel(panel,true);
    if (localPreviewDialog) localPreviewDialog->sig_onRemoved.connect([](Entity* removed) {
        if (localPreviewDialog==removed) {
            localPreviewDialog=nullptr;
            musicDialog=false;
#ifdef __ANDROID__
            tilesDialog=false;
            tilesPanelWorld=nullptr;
#endif
            if (wardrobeRequest.id!=kShowWardrobePage) {
                wardrobeDialogWorld=nullptr;
                for (auto& slot:wardrobeCatalog) slot.clear();
            }
        }
    });
}


#ifdef __ANDROID__
constexpr size_t kMusicPageSize=4;
size_t musicPage=0;
float musicScale=1.f;
const World* musicPanelWorld=nullptr;
std::chrono::steady_clock::time_point nextMusicSheetCheck,nextMusicRefresh;
constexpr float kMusicRowFraction=.052f;
std::string safeMusicText(std::string name) {
    for(char& c:name) if(c=='|'||c=='`'||c=='\r'||c=='\n'||static_cast<unsigned char>(c)<32)c='_';
    return name;
}
std::string musicName(size_t index) {
    if(index>=music_android::songs.size())return "No imported songs";
    auto name=safeMusicText(music_android::songs[index]);
    // The list is a single full-width column. Retain the same font rather
    // than shrinking long names; use a bounded ellipsis.
    if(name.size()>27)name=name.substr(0,24)+"...";
    return name;
}
size_t musicPages() {
    return std::max<size_t>(1,(music_android::songs.size()+kMusicPageSize-1)/kMusicPageSize);
}
std::string musicFit(Entity* e,const std::string& value,float maxWidth) {
    std::string shown=value;
    n.setText(e,shown);
    real::SetupTextEntity(e,1,musicScale);
    if(vec(e,"size2d").x<=maxWidth)return shown;
    // Import sanitizes filenames to ASCII; retain the leading color code
    // and measure the actual native font instead of guessing glyph widths.
    std::string base=value;
    if(base.size()>=2&&base.compare(base.size()-2,2,"`o")==0)base.resize(base.size()-2);
    while(base.size()>5) {
        base.pop_back();
        shown=base+"...`o";
        n.setText(e,shown);
        real::SetupTextEntity(e,1,musicScale);
        if(vec(e,"size2d").x<=maxWidth)break;
    }
    return shown;
}
void musicCellText(Entity* dialog,const std::string& name,const std::string& value) {
    auto* hit=find(name,dialog);
    if(!hit||!hit->GetParent())return;
    auto* cell=hit->GetParent();
    const auto wh=vec(cell,"size2d");
    const float pad=std::min(height()*.008f,wh.x*.10f);
    musicFit(hit,value,std::max(1.f,wh.x-2*pad));
    const auto measured=vec(hit,"size2d");
    const float ix=std::max(0.f,(wh.x-measured.x)*.5f);
    const float iy=std::max(0.f,wh.y*.5f-measured.y*.61f);
    pos(hit,ix,iy);
    set(hit,"touchPadding",Variant(Rectf(ix,iy,ix,std::max(0.f,wh.y-iy-measured.y))));
    if(auto* bg=find("BGRect"+name,cell)) {pos(bg,0,0);size(bg,wh.x,wh.y);}
}
Variant* musicBpmInput() {
    auto* input=localPreviewDialog?find("input_string|music_bpm",localPreviewDialog):nullptr;
    auto* component=input?n.component(input,"InputTextRender",false):nullptr;
    auto* value=component?component->GetShared()->GetVarIfExists("text"):nullptr;
    return value&&value->GetType()==Variant::TYPE_STRING?value:nullptr;
}
void syncMusicBpmField() {
    if(auto* value=musicBpmInput())
        value->Set(music_android::preview.bpm()>0?music_preview::decimal(music_android::preview.bpm()):std::string());
}
bool applyMusicBpmField() {
    auto* value=musicBpmInput();
    int bpm=0;char extra;
    if(value) {
        std::istringstream in(value->GetString());
        if((in>>bpm)&&!(in>>extra)&&bpm>=20&&bpm<=200) {
            music_android::setBpm(bpm);syncMusicBpmField();return true;
        }
    }
    music_android::status="Enter BPM 20-200";return false;
}
void refreshMusicButtons() {
    if(!musicDialog||musicHasForm()||!localPickerOpen())return;
    auto label=[](const char* id,const std::string& text) {
        musicCellText(localPreviewDialog,std::string("_button_qol_music_")+id,text+"`o");
    };
    const auto& v=music_android::preview;
    label("play",std::string(v.playing?"`2":"`o")+"Playback: "+(v.playing?"ON":"OFF"));
    label("sheets",std::string(v.sheets?"`2":"`o")+"Show sheets: "+(v.sheets?"ON":"OFF"));
    label("bpm_edit",std::string("`oBPM: ")+(v.bpm()>0?music_preview::decimal(v.bpm()):"-"));

    for(size_t i=musicPage*kMusicPageSize;i<music_android::songs.size()&&i<(musicPage+1)*kMusicPageSize;++i)
        musicCellText(localPreviewDialog,"_button_qol_music_pick_"+music_preview::decimal(i),
                      std::string(i==music_android::selected?"`2":"`o")+musicName(i)+"`o");
    if(auto* status=find("QolMusicStatus",localPreviewDialog)) {
        const auto& message=music_android::status;
        std::string visible=safeMusicText(message);
        if(message=="Ready"||message=="Playback stopped"||message.empty())visible=v.playing?"Playing locally":"";
        else if(message=="Song does not fit in this world")visible="Song too large";
        else if(message=="Native music function unavailable")visible="Audio unavailable";
        musicFit(status,"`o"+visible,std::max(1.f,(vec(localPreviewDialog,"size2d").x-height()*.033f)*.5f));
    }
}
void syncMusicExportRow(Entity* dialog,const World* current) {
    nextMusicSheetCheck=std::chrono::steady_clock::now()+std::chrono::milliseconds(350);
    auto* panel=find("QolPickerPanel",dialog);
    if(!panel)return;
    static const std::string button="_button_qol_music_export";
    const std::string cellName="QolMusicCell"+button;
    auto* cell=find(cellName,panel);
    const bool show=current && current==musicPanelWorld && music_android::canExportWorldSheet(current);
    if(show==static_cast<bool>(cell))return;

    const float H=height(),pad=H*.012f,gap=H*.006f,row=H*kMusicRowFraction;
    const auto dimensions=vec(panel,"size2d");
    if(show) {
        const float rowWidth=dimensions.x-2*pad;
        const float y=dimensions.y-pad+gap;
        cell=n.rect(panel,CL_Vec2f(pad,y),CL_Vec2f(rowWidth,row),0,0);
        if(!cell)return;
        n.setName(cell,cellName);
        pickerButton(cell,button,"Export .GMSF",0,0,rowWidth,row,false,ButtonSize::Cell,musicScale);
        musicCellText(cell,button,"`oExport .GMSF`o");
    } else {
        n.remove(panel,cell,true);
    }
    const float newHeight=dimensions.y+(show?row+gap:-(row+gap));
    size(panel,dimensions.x,newHeight);
    size(dialog,dimensions.x,newHeight);
}

void layoutMusicPanel(Entity* dialog) {
    const float W=width(),H=height(),pad=H*.012f,gap=H*.006f,row=H*kMusicRowFraction;
    const float panelW=std::min(W*.5f-pad,std::max(W*.36f,H*.59f));
    const float innerW=panelW-2*pad,half=(innerW-gap)*.5f;
    if(musicForm==MusicForm::Delete) {
        auto* panel=pickerPanel(dialog,W-pad-panelW,H*.095f,panelW,2*pad+3*row+2*gap);
        if(!panel)return;
        const float font=n.enforceFont(1,1.f,23.f);
        const std::string labels[]{"Delete imported song?",safeMusicText(pendingSongDelete)};
        for(size_t i=0;i<2;++i) {
            if(auto* label=real::CreateTextLabelEntity(panel,"",pad,pad+i*(row+gap),labels[i])) {
                real::SetupTextEntity(label,1,font);
                const auto dimensions=vec(label,"size2d");
                if(dimensions.x>innerW)real::SetupTextEntity(label,1,font*innerW/dimensions.x);
            }
        }
        const float y=pad+2*(row+gap);
        pickerButton(panel,"button_cancel","Keep song",pad,y,half,row,false,ButtonSize::Cell);
        pickerButton(panel,"_button_qol_music_confirm_delete","Delete",pad+half+gap,y,half,row,
                     false,ButtonSize::Cell,0.f,kMusicDeleteColor);
        return;
    }
    musicPage=std::min(musicPage,musicPages()-1);
    const size_t start=musicPage*kMusicPageSize;
    const size_t count=std::min(kMusicPageSize,music_android::songs.size()-std::min(start,music_android::songs.size()));
    const bool paged=musicPages()>1;
    // Two matching button columns, a single checkbox/status row and a
    // full-width song list. No empty heading/status rows.
    const bool canDelete=!music_android::songs.empty();
    const size_t rows=5+std::max<size_t>(1,count)+(paged?1:0)+(canDelete?1:0);
    const float panelH=2*pad+rows*row+(rows-1)*gap;
    Entity* panel=pickerPanel(dialog,W-pad-panelW,H*.095f,panelW,panelH);
    if(!panel)return;
    musicScale=n.enforceFont(1,1.f,23.f);
    if(auto* measure=real::CreateTextLabelEntity(panel,"QolMusicMeasure",0,0,"Show sheets: OFF")) {
        const char* controls[]={"Show sheets: OFF","Playback: OFF","Reset BPM","Music Preview","BPM: 200","Playing locally","Audio unavailable","Next page","Previous page"};
        for(const auto* value:controls) {
            n.setText(measure,value);real::SetupTextEntity(measure,1,musicScale);
            const auto m=vec(measure,"size2d");
            musicScale*=std::min({1.f,(half-H*.017f)/std::max(1.f,m.x),row*.59f/std::max(1.f,m.y)});
        }
        n.setText(measure,"Overlay wallpapers");real::SetupTextEntity(measure,1,musicScale);
        musicScale*=std::min(1.f,std::max(1.f,half-H*.055f)/std::max(1.f,vec(measure,"size2d").x));
        n.remove(panel,measure,true);
    }
    auto text=[&](const char* name,const std::string& label,float x,float y) {
        if(auto* e=real::CreateTextLabelEntity(panel,name,x,y,label)) {
            real::SetupTextEntity(e,1,musicScale);
            pos(e,x,y+std::max(0.f,row*.5f-vec(e,"size2d").y*.61f));
        }
    };
    // All control cells use the same exact width/height, fixed native
    // button backing rectangle and one font. Song rows alone span both cells.
    auto button=[&](const std::string& name,const std::string& label,float x,float y,float w,bool active=false,
                    uint32_t backgroundColor=0) {
        if(auto* cell=n.rect(panel,CL_Vec2f(x,y),CL_Vec2f(w,row),0,0)) {
            n.setName(cell,"QolMusicCell"+name);
            pickerButton(cell,name,label,0,0,w,row,active,ButtonSize::Cell,musicScale,backgroundColor);
            musicCellText(cell,name,name=="button_cancel"?label:std::string(active?"`2":"`o")+label+"`o");
        }
    };
    auto pair=[&](const char* a,const char* al,const char* b,const char* bl,float y) {
        button(a,al,pad,y,half);
        button(b,bl,pad+half+gap,y,half);
    };
    float y=pad;
    text("QolMusicTitle","`oMusic Preview",pad,y);
    button("button_cancel","Close",pad+half+gap,y,half);
    y+=row+gap;
    pair("_button_qol_music_play","Playback: OFF","_button_qol_music_sheets","Show sheets: OFF",y);
    y+=row+gap;
    pair("_button_qol_music_bpm_edit","BPM: 150","_button_qol_music_bpm_reset","Reset BPM",y);
    y+=row+gap;
    if(auto* check=n.createCheckBox(panel,"qol_music_overlay","Overlay wallpapers",pad,y,
                                   music_android::preview.overlayWallpapers,1,musicScale,false,"",false,"")) {
        check->GetFunction("OnButtonSelected")->sig_function.connect([check](VariantList*) {
            music_android::preview.overlayWallpapers=check->GetVar("checked")->GetUINT32()==1;
        });
    }
    text("QolMusicStatus","`o",pad+half+gap,y);
    y+=row+gap;
    if(paged) {
        const auto page=music_preview::decimal(musicPage+1)+"/"+music_preview::decimal(musicPages());
        button("_button_qol_music_page_prev","< "+page,pad,y,half);
        button("_button_qol_music_page_next",page+" >",pad+half+gap,y,half);
        y+=row+gap;
    }
    button("_button_qol_music_import","Import .GMSF or .ZIP",pad,y,innerW);
    y+=row+gap;
    if(canDelete) {
        button("_button_qol_music_delete","Delete selected song",pad,y,innerW,false,kMusicDeleteColor);
        y+=row+gap;
    }
    if(!count)text("QolMusicEmpty","`oNo imported songs",pad,y);
    for(size_t i=start;i<start+count;++i) {
        button("_button_qol_music_pick_"+music_preview::decimal(i),musicName(i),pad,y,innerW,i==music_android::selected);
        y+=row+gap;
    }
    auto* logic=real::GetApp()->GetGameLogic();
    musicPanelWorld=logic?logic->m_pWorld:nullptr;
    syncMusicExportRow(dialog,musicPanelWorld);
}
bool applyMusicLayout() {
    auto* logic=real::GetApp()->GetGameLogic();
    if(!world()||!logic||!logic->m_pWorld)return false;
    const auto& map=logic->m_pWorld->m_tiles;
    return music_android::place(map.m_sizeX,map.m_sizeY);
}
void changeMusicView(MusicForm form) {
    if(auto* scroll=find("scroll_child",localPreviewDialog)) {
        musicForm=form;
        musicRequestWorld=real::GetApp()->GetGameLogic()->m_pWorld;
        killDialog(scroll,false,false);
    }
}
std::string rackField(const char* kind,size_t index) {
    return std::string("rack_")+kind+music_preview::decimal(index);
}
bool rackNumber(const std::string& field,int& value) {
    auto* input=find("input_string|"+field,localPreviewDialog);
    auto* component=input?n.component(input,"InputTextRender",false):nullptr;
    auto* text=component?component->GetShared()->GetVarIfExists("text"):nullptr;
    if(!text || text->GetType()!=Variant::TYPE_STRING)return false;
    char extra;
    std::istringstream in(text->GetString());
    return (in>>value) && !(in>>extra);
}
bool applyRack() {
    auto& preview=music_android::preview;
    if(musicTile<0 || static_cast<size_t>(musicTile)>=preview.song.cells.size()) return false;
    auto rack=preview.song.cells[musicTile].rack;
    if(!rackNumber("rack_volume",rack.volume)) return false;
    for(size_t i=0;i<rack.slots.size();++i) {
        auto& slot=rack.slots[i];
        if(!rackNumber(rackField("type",i),slot.type) ||
           (slot.type && !rackNumber(rackField("row",i),slot.row))) return false;
    }
    return preview.editRack(musicTile,rack);
}
std::string musicTileText() {
    const auto& cells=music_android::preview.song.cells;
    if(musicTile<0 || static_cast<size_t>(musicTile)>=cells.size())return {};
    const auto& cell=cells[musicTile];
    std::string text;
    if(cell.type==15) {
        text+="add_label|small|Audio Rack Preview|left|\n";
        text+="add_smalltext|Type 0 clears a slot. Rows 0-13 run from top to bottom.|\n";
        text+="add_text_input|rack_volume|Volume (0-100)|"+music_preview::decimal(cell.rack.volume)+"|3|\n";
        for(size_t i=0;i<cell.rack.slots.size();++i) {
            const auto& slot=cell.rack.slots[i];
            const auto label="Slot "+music_preview::decimal(i+1);
            const auto sample=music_preview::samplePath({slot.type,slot.row,100});
            if(!sample.empty())text+="add_smalltext|"+label+" "+sample.substr(12,sample.size()-16)+"|\n";
            text+="add_text_input|"+rackField("type",i)+"|"+label+" type|"+music_preview::decimal(slot.type)+"|2|\n";
            text+="add_text_input|"+rackField("row",i)+"|"+label+" row|"+music_preview::decimal(slot.row)+"|2|\n";
        }
        text+="add_button|qol_music_rack_apply|Apply locally|noflags|0|0|\n";
    } else if(cell.type==12 || cell.type==13) {
        text+=cell.type==12?"add_label|small|Repeat Start Preview|left|\n":"add_label|small|Repeat End Preview|left|\n";
        text+="add_smalltext|Staff row "+music_preview::decimal(cell.row)+". This gear carries no editable fields.|\n";
    } else return {};
    return text+"end_dialog|qol_local_music_tile|Close||\n";
}
void selectMusicButton(const std::string& name) {
    if(!world())return;
    if(musicForm==MusicForm::Delete) {
        if(name=="qol_music_confirm_delete") {
            if(music_android::deleteSelected(pendingSongDelete) && !music_android::songs.empty()) {
                musicPage=music_android::selected/kMusicPageSize;
                applyMusicLayout();
            }
            pendingSongDelete.clear();
            changeMusicView(MusicForm::Library);
        } else if(name=="button_cancel") {
            pendingSongDelete.clear();
            changeMusicView(MusicForm::Library);
        }
        return;
    }
    if(musicForm==MusicForm::Tile) {
        if(name=="qol_music_rack_apply") {
            if(applyRack()) {
                if(auto* scroll=find("scroll_child",localPreviewDialog))killDialog(scroll,true,false);
            } else real::LogToConsole("`oEnter a playable type, row 0-13 and volume 0-100.");
        }
        return;
    }
    if(musicForm==MusicForm::Bpm) {
        if(name=="qol_music_bpm_apply") {
            if(applyMusicBpmField())changeMusicView(MusicForm::Library);
            else real::LogToConsole("`oEnter a BPM from 20 to 200.");
        } else if(name=="qol_music_bpm_reset") {
            music_android::setBpm(music_android::preview.song.bpm);
            syncMusicBpmField();
        } else if(name=="qol_music_bpm_back"||name=="button_cancel")changeMusicView(MusicForm::Library);
        return;
    }
    if(name=="qol_music_import") {
        auto previous=music_android::status;
        if(music_android::openPicker())music_android::status=std::move(previous);
        refreshMusicButtons();
        return;
    }
    if(name=="qol_music_export") {
        auto* logic=real::GetApp()->GetGameLogic();
        if(logic && logic->m_pWorld==musicPanelWorld)
            music_android::exportWorldSheet(logic->m_pWorld,logic->m_pWorldRenderer);
        syncMusicExportRow(localPreviewDialog,logic?logic->m_pWorld:nullptr);
        refreshMusicButtons();
        return;
    }
    if(name=="qol_music_delete" && music_android::selected<music_android::songs.size()) {
        pendingSongDelete=music_android::songs[music_android::selected];
        changeMusicView(MusicForm::Delete);
        return;
    }
    if(name=="qol_music_bpm_edit") {
        if(music_android::preview.world)changeMusicView(MusicForm::Bpm);
        return;
    }
    if(name=="qol_music_page_prev"||name=="qol_music_page_next") {
        const size_t pages=musicPages();
        const size_t page=(musicPage+(name=="qol_music_page_prev"?pages-1:1))%pages;
        if(page!=musicPage)if(auto* scroll=find("scroll_child",localPreviewDialog)) {
            musicPage=page;
            musicRequestWorld=real::GetApp()->GetGameLogic()->m_pWorld;
            killDialog(scroll,false,false);
        }
        return;
    }
    if(!music_android::preview.world)return;
    const std::string prefix="qol_music_pick_";
    if(name.compare(0,prefix.size(),prefix)==0) {
        size_t index=0;char extra;
        std::istringstream in(name.substr(prefix.size()));
        if(!(in>>index)||(in>>extra)||index>=music_android::songs.size())return;
        if(index!=music_android::selected) {
            const bool wasPlaying=music_android::preview.playing,wasSheets=music_android::preview.sheets;
            const bool overlay=music_android::preview.overlayWallpapers;
            music_android::select(index,real::GetApp()->GetGameLogic()->m_pWorld);
            syncMusicBpmField();
            music_android::preview.overlayWallpapers=overlay;
            if(applyMusicLayout()) {
                music_android::preview.sheets=wasSheets;
                if(wasPlaying)music_android::togglePlayback();
            }
        }
    } else if(name=="qol_music_play")music_android::togglePlayback();
    else if(name=="qol_music_sheets") {
        if(music_android::preview.sheets)music_android::preview.sheets=false;
        else if(!music_android::preview.placements.empty()||applyMusicLayout())music_android::preview.sheets=true;
    } else if(name=="qol_music_bpm_reset")music_android::setBpm(music_android::preview.song.bpm);
    refreshMusicButtons();
}
void updateMusic() {
    const World* current=world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr;
    music_android::tick(current);
    if(musicDialog && !musicHasForm() && localPickerOpen() && current && current==musicPanelWorld) {
        const auto now=std::chrono::steady_clock::now();
        if(now>=nextMusicRefresh) {
            nextMusicRefresh=now+std::chrono::seconds(1);
            if(music_android::refreshSongs()) {
                musicPage=music_android::selected/kMusicPageSize;
                changeMusicView(MusicForm::Library);
                return;
            }
        }
        if(now>=nextMusicSheetCheck)syncMusicExportRow(localPreviewDialog,current);
    }
    if(!musicRequestWorld)return;
    if(current!=musicRequestWorld) {musicRequestWorld=nullptr;return;}
    if(!localCommandReady()||menuOpen()||editor)return;
    musicRequestWorld=nullptr;
    Entity* parent=find("GUI");if(!parent)return;
    if(musicForm==MusicForm::Library && music_android::refreshSongs())
        musicPage=music_android::selected/kMusicPageSize;
    nextMusicRefresh=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    if(music_android::preview.world!=current ||
       (music_android::preview.song.first<0 && !music_android::songs.empty())) {
        musicPage=music_android::selected/kMusicPageSize;
        if(!music_android::songs.empty()) {
            music_android::select(music_android::selected,current);
            applyMusicLayout();
        }
    }
    weatherForm=0;
    std::string text="set_default_color|`o\n";
    if(musicForm==MusicForm::Tile) {
        const auto form=musicTileText();
        if(form.empty())return;
        text+=form;
    } else if(musicForm==MusicForm::Delete) {
        text+="add_spacer|small|\nend_dialog|qol_local_music_delete|Keep song||\n";
    } else if(musicForm==MusicForm::Bpm&&music_android::preview.world==current) {
        text+="add_label|small|Music tempo|left|\n";
        text+="add_text_input|music_bpm|BPM (20-200)|"+music_preview::decimal(music_android::preview.bpm())+"|3|\n";
        text+="add_button|qol_music_bpm_apply|Apply BPM|noflags|0|0|\n";
        text+="add_button|qol_music_bpm_reset|Reset BPM|noflags|0|0|\n";
        text+="end_dialog|qol_local_music_bpm|Back||\n";
    } else {
        musicForm=MusicForm::Library;
        text+="add_spacer|small|\nend_dialog|qol_local_music|||\n";
    }
    openLocalPreviewDialog(parent,text,false,false,true);
    refreshMusicButtons();
}

constexpr size_t kTilesPageSize=5;
size_t tilesPages() {
    return std::max<size_t>(1,(tiles_android::files.size()+kTilesPageSize-1)/kTilesPageSize);
}

void layoutTilesPanel(Entity* dialog) {
    const float W=width(),H=height(),pad=H*.012f,gap=H*.006f,row=H*kMusicRowFraction;
    const float panelW=std::min(W*.5f-pad,std::max(W*.36f,H*.59f));
    const float inner=panelW-2*pad,half=(inner-gap)*.5f;
    tilesPage=std::min(tilesPage,tilesPages()-1);
    const size_t start=tilesPage*kTilesPageSize;
    const size_t count=std::min(kTilesPageSize,tiles_android::files.size()-start);
    const bool confirm=!pendingTilesDelete.empty();
    if(!confirm)tilesPanelFiles=tiles_android::files;
    const size_t rows=confirm?3:4+std::max<size_t>(1,count)+(tilesPages()>1?1:0);
    const float panelH=2*pad+rows*row+(rows-1)*gap;
    Entity* panel=pickerPanel(dialog,W-pad-panelW,H*.095f,panelW,panelH);
    if(!panel)return;
    const float font=n.enforceFont(1,1.f,21.f);
    auto button=[&](const std::string& id,const std::string& label,float x,float y,float w) {
        if(auto* cell=n.rect(panel,CL_Vec2f(x,y),CL_Vec2f(w,row),0,0)) {
            pickerButton(cell,id,label,0,0,w,row,false,ButtonSize::Cell,font);
            const auto old=musicScale;
            musicScale=font;
            musicCellText(cell,id,id=="button_cancel"?label:"`o"+label+"`o");
            musicScale=old;
        }
    };
    auto label=[&](const std::string& text,float y) {
        if(auto* node=real::CreateTextLabelEntity(panel,"QolTilesLabel",pad,y,"")) {
            const auto old=musicScale;
            musicScale=font;
            musicFit(node,"`o"+text,inner);
            musicScale=old;
        }
    };
    const float right=pad+half+gap;
    float y=pad;
    if(confirm) {
        label("Delete saved tile preset?",y);
        y+=row+gap;
        label(safeMusicText(pendingTilesDelete),y);
        y+=row+gap;
        button("_button_qol_tiles_keep","Keep preset",pad,y,half);
        button("_button_qol_tiles_confirm_delete","Delete preset",right,y,half);
        return;
    }
    label("Tile Layouts",y);
    button("button_cancel","Close",right,y,half);
    y+=row+gap;
    button("_button_qol_tiles_import","Import",pad,y,half);
    button("_button_qol_tiles_export","Export .GTILES",right,y,half);
    y+=row+gap;
    button("_button_qol_tiles_clear","Hide preview",pad,y,inner);
    y+=row+gap;
    label(tiles_android::status.empty()?"Select a layout to preview":safeMusicText(tiles_android::status),y);
    y+=row+gap;
    if(tilesPages()>1) {
        const auto page=music_preview::decimal(tilesPage+1)+"/"+music_preview::decimal(tilesPages());
        button("_button_qol_tiles_previous","< "+page,pad,y,half);
        button("_button_qol_tiles_next",page+" >",right,y,half);
        y+=row+gap;
    }
    if(!count)label("No saved layouts",y);
    for(size_t i=start;i<start+count;++i) {
        const auto& file=tiles_android::files[i];
        auto name=safeMusicText(file.substr(0,file.size()-7));
        if(name.size()>26) {
            // Keep the timestamp or duplicate suffix visible.
            size_t tail=name.size()-12;
            while(tail<name.size() && (static_cast<unsigned char>(name[tail])&0xc0)==0x80)++tail;
            size_t head=11;
            while(head>0 && (static_cast<unsigned char>(name[head])&0xc0)==0x80)--head;
            name=name.substr(0,head)+"..."+name.substr(tail);
        }
        const auto index=music_preview::decimal(i);
        const float deleteWidth=inner*.25f;
        button("_button_qol_tiles_apply_"+index,name,pad,y,inner-deleteWidth-gap);
        button("_button_qol_tiles_delete_"+index,"Delete",pad+inner-deleteWidth,y,deleteWidth);
        y+=row+gap;
    }
}

void redrawTilesPanel(const World* current) {
    if(auto* scroll=find("scroll_child",localPreviewDialog)) {
        tilesRequestWorld=current;
        killDialog(scroll,false,false);
    }
}

void selectTilesButton(const std::string& name) {
    const auto* current=world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr;
    if(!current || current!=tilesPanelWorld)return;
    if(!pendingTilesDelete.empty()) {
        if(name=="qol_tiles_confirm_delete")tiles_android::deletePreset(pendingTilesDelete);
        else if(name!="qol_tiles_keep" && name!="button_cancel")return;
        pendingTilesDelete.clear();
    } else if(name=="qol_tiles_import") {
        if(tiles_android::openPicker())return;
        tiles_android::status="Could not open the document picker";
    } else if(name=="qol_tiles_export") {
        tiles_android::exportWorld(current);
    } else if(name=="qol_tiles_clear") {
        tiles_android::clear();
        tiles_android::status="Preview hidden";
    } else if(name=="qol_tiles_previous" || name=="qol_tiles_next") {
        const auto pages=tilesPages();
        tilesPage=(tilesPage+(name=="qol_tiles_previous"?pages-1:1))%pages;
    } else {
        const std::string deletePrefix="qol_tiles_delete_";
        const bool deleting=name.compare(0,deletePrefix.size(),deletePrefix)==0;
        const std::string prefix=deleting?deletePrefix:"qol_tiles_apply_";
        if(name.compare(0,prefix.size(),prefix)!=0)return;
        std::istringstream input(name.substr(prefix.size()));
        size_t index;
        char trailing;
        if(!(input>>index) || (input>>trailing) || index>=tilesPanelFiles.size())return;
        const auto& filename=tilesPanelFiles[index];
        if(deleting)pendingTilesDelete=filename;
        else {
            const auto file=std::find(tiles_android::files.begin(),tiles_android::files.end(),filename);
            if(file!=tiles_android::files.end())tiles_android::apply(file-tiles_android::files.begin(),current);
        }
    }
    redrawTilesPanel(current);
}

void updateTiles() {
    const auto* current=world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr;
    if(tiles_android::activeWorld && tiles_android::activeWorld!=current) tiles_android::clear();
    if(!current || (tilesPanelWorld && tilesPanelWorld!=current))pendingTilesDelete.clear();
    if(tilesDialog && tilesPanelWorld==current && current && localPickerOpen()) {
        const auto now=std::chrono::steady_clock::now();
        if(now>=nextTilesRefresh) {
            nextTilesRefresh=now+std::chrono::seconds(1);
            if(tiles_android::refreshFiles()) {
                if(tiles_android::status=="Saving layout")tiles_android::status="Layout saved";
                redrawTilesPanel(current);
                return;
            }
        }
    }
    if(!tilesRequestWorld)return;
    if(tilesRequestWorld!=current) {tilesRequestWorld=nullptr;return;}
    if(!localCommandReady() || menuOpen() || editor || localPreviewDialog)return;
    tilesRequestWorld=nullptr;
    auto* parent=find("GUI");
    if(!parent)return;
    tiles_android::refreshFiles();
    weatherForm=0;
    openLocalPreviewDialog(parent,"set_default_color|`o\nadd_spacer|small|\nend_dialog|qol_local_tiles|||\n",
                           false,false,false,true);
    if(localPreviewDialog)tilesPanelWorld=current;
}

#endif

void selectDialogButton(VariantList* args) {
    if (!localPreviewDialog) {
        n.dialogSelect(args);
        return;
    }
    Entity* clicked=args && args->Get(1).GetType()==Variant::TYPE_ENTITY ? args->Get(1).GetEntity():nullptr;
    const bool current=find("GenericDialog")==localPreviewDialog;
    if (!isInPreviewDialog(clicked)) {
        if (!current) n.dialogSelect(args);
        return;
    }
    if (!current) return;
    std::string name=clicked->GetName();
    const bool cancel=name=="button_cancel";
    // Native add_button prefixes the command ID in the entity name.
    constexpr char nativePrefix[]="_button_";
    if (name.compare(0,sizeof(nativePrefix)-1,nativePrefix)==0)
        name.erase(0,sizeof(nativePrefix)-1);
    if (cancel) {
#ifdef __ANDROID__
        if(musicDialog&&(musicForm==MusicForm::Bpm||musicForm==MusicForm::Delete)) {selectMusicButton("button_cancel");return;}
        if(tilesDialog&&!pendingTilesDelete.empty()) {selectTilesButton("button_cancel");return;}
#endif
        if (Entity* scroll=find("scroll_child",localPreviewDialog))
            killDialog(scroll,true,false);
        return;
    }
#ifdef __ANDROID__
    if (musicDialog) { selectMusicButton(name); return; }
    if (tilesDialog) { selectTilesButton(name); return; }
#endif
    if (punchEffectsDialog) {
        if (name=="qol_effects_reset") requestWardrobe(kResetPunchEffect);
        else if (name=="qol_items_previous" && wardrobePage>0) changeWardrobePage(-1,wardrobePage-1);
        else if (name=="qol_items_next" && wardrobePage+1<wardrobePageCount()) changeWardrobePage(-1,wardrobePage+1);
        else forEachPunchEffect([&](int effect) {
            if (name==previewButtonId("effects",effect)) requestWardrobe(kPunchEffectButton+effect);
        });
        return;
    }
    if (wardrobeDialog) {
        if (name=="qol_items_reset") requestWardrobe(kResetWardrobe);
        else if (name=="qol_items_previous" && wardrobePage>0) changeWardrobePage(wardrobeSlot,wardrobePage-1);
        else if (name=="qol_items_next" && wardrobePage+1<wardrobePageCount())
            changeWardrobePage(wardrobeSlot,wardrobePage+1);
        else {
            for (unsigned slot=0;slot<wardrobeCatalog.size();++slot)
                if (name==previewButtonId("items_slot",slot) && !wardrobeCatalog[slot].empty()) {
                    if (static_cast<int>(slot)!=wardrobeSlot) changeWardrobePage(slot,0);
                    return;
                }
            forEachWardrobeRow([&](const game::local_wardrobe::Choice& item) {
                if (name==previewButtonId("items",item.id)) requestWardrobe(item.id);
            });
        }
        return;
    }
    if (name=="qol_weather_list") return changeWeatherView(0,weatherPage);
    if (name=="qol_weather_previous" && weatherPage>0) return changeWeatherView(0,weatherPage-1);
    if (name=="qol_weather_next" && weatherPage+1<kWeatherPages) return changeWeatherView(0,weatherPage+1);
    int selected=kNoWeatherRequest;
    if (name=="qol_weather_reset") selected=kResetWeather;
    for (const auto& weather:game::local_weather::kChoices)
        if (name==previewButtonId("weather",weather.id)) { selected=weather.id; break; }
    if (selected==kNoWeatherRequest) {
        markWeatherStatus(kOpenWeatherDialog,"unrecognized button");
        return;
    }
    if (const char* field=weatherField(selected)) {
        if (weatherForm!=selected) return changeWeatherView(selected,weatherPage);
        Entity* input=find(std::string("input_string|")+field,localPreviewDialog);
        EntityComponent* component=input ? n.component(input,"InputTextRender",false) : nullptr;
        Variant* text=component ? component->GetShared()->GetVarIfExists("text") : nullptr;
        if (!text || text->GetType()!=Variant::TYPE_STRING) {
            markWeatherStatus(selected,"dialog input missing");
            return;
        }
        requestWeather(selected,text->GetString());
    } else {
        requestWeather(selected);
    }
}

void updateWeather() {
    if (weatherRequest.id==kNoWeatherRequest)return;
    if(weatherRequest.id==kOpenWeatherDialog&&world()&&
       ((changingWeatherView&&localPreviewDialog)||!localCommandReady()))return;
    const WeatherRequest request=weatherRequest;
    const bool reopening=changingWeatherView;
    weatherRequest={};
    changingWeatherView=false;
    if (!world() || !request.world || real::GetApp()->GetGameLogic()->m_pWorld!=request.world) {
        markWeatherStatus(request.id,"enter a world first");
        return;
    }
    if (request.id==kOpenWeatherDialog) {
        if (menuOpen() || editor) {
            markWeatherStatus(request.id,"close the current menu first");
            return;
        }
        if (!reopening) {
            weatherForm=0;
            weatherPage=0;
        }
        Entity* parent=find("GUI");
        if (!parent) {
            markWeatherStatus(request.id,"GUI missing");
            return;
        }
        std::string text="set_default_color|`o\n";
        if (const char* field=weatherField(weatherForm)) {
            const bool heatwave=weatherForm==game::local_weather::kHeatwave;
            std::string value=heatwave?"255 128 64":weatherForm==game::local_weather::kStuff?"2":"14";
            if (appliedWeather.id==weatherForm && !appliedWeather.parameter.empty() &&
                appliedWeather.parameter.find_first_of("|\r\n")==std::string::npos)
                value=appliedWeather.parameter;
            text+=std::string("add_label|big|")+localWeatherName(weatherForm)+"|left|\n";
            text+=std::string("add_text_input|")+field+"|"+
                  (heatwave?"Heatwave RGB":"Item name or ID")+"|"+value+"|36|\n";
            text+="add_button|"+previewButtonId("weather",weatherForm)+"|Apply|noflags|0|0|\n";
            text+="add_button|qol_weather_list|Weather list|noflags|0|0|\n";
            text+="end_dialog|qol_local_weather|Close||\n";
        } else {
            text+="add_spacer|small|\nend_dialog|qol_local_weather|||\n";
        }
        markWeatherStatus(request.id,"creating native dialog");
        openLocalPreviewDialog(parent,text,false);
        markWeatherStatus(request.id,localPreviewDialog?"dialog ready":"dialog creation failed");
        return;
    }
    if (request.id==kResetWeather) {
        saveWeatherChoice(kResetWeather,{});
        if (keepPreview(kKeepWeather)) n.save(real::GetApp());
        appliedWeather={};
        refreshWeatherSelection();
    }
    markWeatherStatus(request.id,"checking native renderer");
    void* renderer=n.worldRenderer();
    if (!renderer) {
        markWeatherStatus(request.id,"renderer missing");
        return;
    }
    if (request.id==kResetWeather) {
        markWeatherStatus(request.id,"restoring saved background");
        if (!n.resetWeather(renderer)) {
            markWeatherStatus(request.id,"no local preview active");
            return;
        }
        markWeatherStatus(request.id,"restored, waiting for first render");
    } else {
        const unsigned revision=n.weatherRevision(renderer,request.world);
        if (!revision) {
            markWeatherStatus(request.id,"native preview unavailable");
            return;
        }
        markWeatherStatus(request.id,"initializing native weather");
        if (const char* error=n.weatherPreview(renderer,request.id,request.parameter)) {
            markWeatherStatus(request.id,error);
            return;
        }
        appliedWeather={request.world,renderer,revision,request.id,request.parameter,true};
        refreshWeatherSelection();
        if (keepPreview(kKeepWeather)) {
            saveWeatherChoice(request.id,request.parameter);
            n.save(real::GetApp());
        }
        markWeatherStatus(request.id,"initialized, waiting for first render");
    }
    weatherFirstFrame=request.id;
}

void restoreRememberedPreviews() {
    const bool weather=keepPreview(kKeepWeather);
    const bool outfit=keepPreview(kKeepItems);
    if (!weather && !outfit) return;
    if (!world()) {
        appliedWeather={};
        appliedOutfitWorld=nullptr;
        appliedOutfitAvatar=nullptr;
        return;
    }

    const auto* current=real::GetApp()->GetGameLogic()->m_pWorld;
    if (weather) {
        const int id=static_cast<int>(pref(kWeatherId)->GetUINT32());
        if (game::local_weather::find(id)) {
            void* renderer=n.worldRenderer();
            const unsigned revision=n.weatherRevision(renderer,current);
            if (revision && (current!=appliedWeather.world || renderer!=appliedWeather.renderer ||
                revision!=appliedWeather.revision || id!=appliedWeather.id)) {
                const std::string value=previewPreference(kWeatherParameter);
                appliedWeather={current,renderer,revision,id,value};
                markWeatherStatus(id,"restoring remembered preview");
                if (const char* error=n.weatherPreview(renderer,id,value))
                    markWeatherStatus(id,error);
                else {
                    appliedWeather.previewApplied=true;
                    refreshWeatherSelection();
                    weatherFirstFrame=id;
                }
            }
        }
    }
    if (outfit) {
        void* avatar=n.wardrobeAvatar();
        if (avatar && (current!=appliedOutfitWorld || avatar!=appliedOutfitAvatar)) {
            const std::string value=previewPreference(kItemsSelection);
            if (!value.empty()) {
                std::istringstream input(value);
                game::local_wardrobe::Selection items{};
                bool valid=true;
                for (size_t slot=0;slot<items.size();++slot) {
                    int& id=items[slot];
                    input>>std::ws;
                    if (slot==items.size()-1 && input.eof()) break;
                    if (!(input>>id) || id<0 || id>65535) { valid=false; break; }
                }
                if (valid) n.restoreWardrobe(items);
            }
            appliedOutfitWorld=current;
            appliedOutfitAvatar=avatar;
        }
    }
}

void updateWardrobe() {
    if (wardrobeRequest.id==kNoWardrobeRequest) return;
    if (wardrobeRequest.id==kShowWardrobePage && localPreviewDialog && world())return;
    if ((wardrobeRequest.id==kOpenPunchEffects||wardrobeRequest.id==kOpenWardrobe) &&
        world()&&!localCommandReady())return;
    const WardrobeRequest request=wardrobeRequest;
    wardrobeRequest={};
    if (!world() || !request.world || real::GetApp()->GetGameLogic()->m_pWorld!=request.world)
        return;
    if (request.id==kResetPunchEffect || request.id>=kPunchEffectButton) {
        const int mode=request.id==kResetPunchEffect ? -1 : request.id-kPunchEffectButton;
        if (!n.selectPunchEffect(mode) || !localPreviewDialog) return;
        if (!punchEffectsDialog) return;
        forEachPunchEffect([&](int effect) {
            if (Entity* row=find("_button_"+previewButtonId("effects",effect),localPreviewDialog))
                n.setText(row,(n.selectedPunchEffect()==effect ? "`2" : "`o")+punchEffectLabel(effect)+"`o");
        });
        return;
    }
    if (request.id==kResetWardrobe || request.id>0) {
        if (request.id==kResetWardrobe) n.wardrobeReset();
        else if (!n.wardrobeToggle(request.id)) return;
        if (keepPreview(kKeepItems)) {
            saveOutfitChoice();
            n.save(real::GetApp());
        }
        lastWardrobeItem=request.id==kResetWardrobe ? 0 : request.id;
        if (localPreviewDialog && wardrobeDialog && !punchEffectsDialog) {
            updateWardrobeGrid(localPreviewDialog);
        }
        return;
    }

    if (menuOpen() || editor) return;
    Entity* parent=find("GUI");
    if (!parent) return;
    const bool effects=request.id==kOpenPunchEffects ||
        (request.id==kShowWardrobePage && punchEffectsDialog);
    if (request.id!=kShowWardrobePage) wardrobePage=0;
    if (request.id==kOpenWardrobe) {
        for (auto& slot:wardrobeCatalog) slot.clear();
        for (auto& item:n.wardrobeChoices())
            if (item.slot<wardrobeCatalog.size()) wardrobeCatalog[item.slot].push_back(std::move(item));
        wardrobeSlot=0;
        lastWardrobeItem=0;
        wardrobePage=0;
    }
    std::string text="set_default_color|`o\nadd_spacer|small|\n";
    text+=effects ? "end_dialog|qol_local_effects|||\n" : "end_dialog|qol_local_items|||\n";
    openLocalPreviewDialog(parent,text,true,effects);
}

void hideMenus(bool skipLog,bool skipItems,bool disableDrag,bool disableControls) {
    if (enabled() && panelChatEnabled()) skipLog=skipLog || creatingPanel || panelChat.active || menuChatSession;
    n.hideMenus(skipLog,skipItems,disableDrag,disableControls && !localPreviewTransition && !localPickerOpen());
}
void showMenus(bool skipLog,bool skipItems,bool enableDrag,bool enableControls) {
    if (enabled() && panelChatEnabled()) skipLog=skipLog || creatingPanel || panelChat.active || menuChatSession;
    const bool restoreRespawn=menuRespawnPending && menuChatSession && !creatingPanel &&
        !panelChat.dialog && panelChat.before>=0;
    const float savedHeight=restoreRespawn ? info(0x7c) : 0.f;
    if (restoreRespawn && !skipLog) info(0x7c)=panelChat.before*height();
    n.showMenus(skipLog,skipItems,enableDrag,enableControls);
    if (restoreRespawn) {
        if (!skipLog) info(0x7c)=savedHeight;
        menuRespawnPending=false;
    }
    // Both native gameplay Back paths enable dragging as they slide away.
    const bool returningToWorld=enableDrag && !panelChat.dialog && !editor;
    if (menuChatSession && !creatingPanel && (returningToWorld || !menuPanelOpen())) {
        menuChatSession=false;
        if (!panelChat.dialog) finishPanelChat(enabled() && panelChatEnabled());
    }
}

void setConnecting(bool active) {
#ifdef __ANDROID__
    musicRequestWorld=nullptr;
    tilesRequestWorld=nullptr;
    tiles_android::clear();
    musicForm=MusicForm::Library;
    pendingSongDelete.clear();
    musicTile=-1;
    music_android::clear();
#endif
    connecting=active;
    connectionHeight=-1.f;
    nativePanelChat=false;
    menuRespawnPending=false;
    layoutSwitchGrab=nullptr;
    chatComposer={};
    pauseChatFinger=-1;
    chatDrag={};
    animatedChatGrab=nullptr;
    if (menuChatSession && !panelChat.dialog) panelChat.active=false;
    menuChatSession=false;
    chatDirty=true;
}
Entity* initConnection() {
    // The old WorldSelectMenu can remain present while InitConnection is hidden.
    setConnecting(true);
    return n.initConnection();
}
Entity* worldSelect(Entity* parent,const char* message,bool fromWorld) {
    finishPanelChat(false);
    panelChat={};
    setConnecting(false);
    Entity* screen=n.worldSelect(parent,message,fromWorld);
    if (screen)
        if (Entity* grab=find("ConsoleGrab")) {
            n.removeComponent(grab,kChatInterpolator);
            pos(grab,vec(grab,"pos2d").x,worldSelectLogHeight());
            hideWorldSelectHandle(grab);
        }
    return screen;
}
void mainMenu(VariantList* args) {
    setConnecting(false);
    n.mainMenu(args);
}
ChatScreen chatScreen() {
    if (connecting) return ChatScreen::Connection;
    if (Entity* e=find("WorldSelectMenu")) if (shown(e)) return ChatScreen::WorldSelect;
    for (const char* name:{"MainMenu","LoginMenu"})
        if (Entity* e=find(name)) if (shown(e)) return ChatScreen::Other;
    return world()?ChatScreen::World:ChatScreen::Other;
}
bool handlesStyled = false;
Entity* lastHud = nullptr;
float styledW=0, styledH=0;
float stockLogWidth = 0, stockGrabHeight = 0, stockLogY = 0, stockGrabY = 0;
Entity* styledLog = nullptr;
boost::signals2::scoped_connection logRemoved;
void chatLayout(bool on,float preservedHeight=-1.f) {
    if (!on && !chatStyled) return;
    Entity* log = find("LogRectBG");
    Entity* grab = find("ConsoleGrab");
    if (!log || !grab) return;
    if (styledLog != log) {
        styledLog = log; chatStyled = false;
        logRemoved = log->sig_onRemoved.connect([](Entity*) {
            styledLog=nullptr;
            chatStyled=false;
            chatDrag={};
            animatedChatGrab=nullptr;
            layoutSwitchGrab=nullptr;
        });
    }
    if (!on && !chatStyled) return;
    const float W = width(), H = height();
    Entity* input=find("ConsoleInputBG");
    Entity* inputField=input?find("ConsoleInputBox",input):nullptr;
    // The native HUD constructor marks chatDirty. Chat input can be created
    // independently when the keyboard opens, so detect that separately.
    const bool newInput=(input && originals.find(input)==originals.end()) ||
        (inputField && originals.find(inputField)==originals.end());
    const bool inputChanged=input!=laidOutChatInput;
    const float browserWidth=W*((n.large()?934.f:904.f)/1024.f);
    const Box bounds=box(log);
    const ChatScreen screen=on?chatScreen():ChatScreen::Other;
    const bool contextChanged=on && screen!=styledChatScreen;
    if (screen==ChatScreen::World && styledChatScreen==ChatScreen::WorldSelect && !panelChat.active)
        n.showLogGrabber();
    if (screen==ChatScreen::Connection && (connectionHeight<0 || contextChanged || !chatStyled)) {
        CL_Vec2f nativePos, nativeSize;
        n.defaultLogGeometry(real::GetApp(),nativePos,nativeSize);
        connectionHeight=nativeSize.y/H;
        if (!panelChat.active) n.showLogGrabber();
    }
    const float currentHeight=vec(grab,"pos2d").y;
    const bool ownsAnimation=on && animatedChatGrab==grab;
    const bool animating=ownsAnimation && n.component(grab,kChatInterpolator,false);
    const float targetHeight=preservedHeight>=0 ? preservedHeight :
        (animating || nativePanelChat) ? currentHeight : ownsAnimation ? H*animatedChatHeight :
        on && panelChat.active ? H*panelChat.height :
        screen==ChatScreen::Connection ? H*connectionHeight :
        screen==ChatScreen::WorldSelect ? worldSelectLogHeight() : -1.f;
    if (!on && animatedChatGrab==grab) n.removeComponent(grab,kChatInterpolator);
    if (!animating) animatedChatGrab=nullptr;
    const bool movedHandle=targetHeight>=0 &&
        (std::abs(currentHeight-targetHeight)>.01f || std::abs(info(0xb0)-targetHeight)>.01f);
    const bool movedLog=on && (std::abs(bounds.l)>.01f || std::abs(bounds.w()-browserWidth)>.01f);
    if (chatStyled==on && !chatDirty && W==styledW && H==styledH && !newInput && !movedLog && !contextChanged) {
        if (movedHandle || (on && inputChanged)) {
            if (movedHandle) {
                layingOutChat=true;
                pos(grab,W*.5f,targetHeight);
                layingOutChat=false;
            }
            resizeBrowserLog(grab,log);
            if (screen==ChatScreen::World && !panelChat.active) updateTouch();
        }
        return;
    }
    const bool viewportChanged = W!=styledW || H!=styledH;
    const bool hudDirty = chatDirty;
    chatDirty=false; styledW=W; styledH=H;
    bool entering=on && !chatStyled;
    layingOutChat=true;
    if (entering) {
        stockLogWidth=info(0xa0);
        stockGrabHeight=handlesStyled ? remember(grab).s.y : info(0x44);
        remember(grab).p=vec(grab,"pos2d");
        stockLogY=*n.lastLogY;
        stockGrabY=info(0xb0);
    }
    if (!on) {
        info(0xa0)=stockLogWidth;
        info(0x44)=stockGrabHeight;
        info(0xb0)=stockGrabY;
        *n.lastLogY=stockLogY;
        if (preservedHeight>=0) {
            pos(grab,remember(grab).p.x,preservedHeight);
            info(0x44)=vec(grab,"size2d").y;
        } else {
            restore(grab);
        }
    }
    if (on) remember(grab);
    bool firstBrowserLayout=on && pref("qolBrowserChatLayoutVersion")->GetUINT32()!=1;
    // Remove native safe-area inset from the chat only. The browser starts the
    // log at canvas x=0; widening it while retaining that inset is insufficient.
    if (Entity* parent=find("ConsoleLogParent")) {
        Geometry& stock=remember(parent);
        if (entering) stock=read(parent);
        if (on) screenPos(parent,0,0); else restore(parent);
    }
    // init_log(): iPadMapX(934), or 904 on small screens. Width is a fraction
    // of the actual native canvas, leaving the browser HUD column on the right.
    const float G=browserWidth;
    for (const char* name : {"LogRectBG", "ConsoleLog", "LogScroller", "ConsoleInputBG", "ConsoleInputBox"}) {
        Entity* e = find(name);
        if (!e) continue;
        Variant* reference=e->GetVar("qolBrowserWidthReference");
        if (entering || reference->GetType()!=Variant::TYPE_FLOAT)
            set(reference,Variant(info(0xa0)));
        Geometry& g = remember(e);
        if (entering) g=read(e);
        if (!on) restore(e);
        size(e,std::max(1.f,g.s.x+(on?G:stockLogWidth)-reference->GetFloat()),vec(e,"size2d").y);
        if (on && (std::string(name)=="LogRectBG" || std::string(name)=="ConsoleInputBG")) {
            Box b=box(e);screenPos(e,0,b.t);
        }
    }
    if (!on) if (Entity* scroll=find("ChatTextScroll")) restore(scroll);
    if (Entity* console=find("ConsoleLog")) real::SetupTextEntity(console,0,on?browserLogScale():n.logScale());
    if (on) {
        info(0xa0) = G; info(0x44) = vec(grab, "size2d").y;
        float y=vec(grab,"pos2d").y;
        if (targetHeight>=0) {
            y=targetHeight;
        } else if (entering || contextChanged) {
            if (screen==ChatScreen::World) {
                const float saved=std::max(0.f,std::min(number("qolBrowserChatHeight",.2f),.6f));
                y=H*(firstBrowserLayout?.2f:saved);
            } else {
                y=H*.2f;
            }
        }
        // Between transitions, keep the live drag position.
        pos(grab,W*.5f,y);
        resizeBrowserLog(grab,log);
    }
    layingOutChat=false;
    if (!on && preservedHeight>=0) n.logChanged(nullptr);
    if (screen!=ChatScreen::Connection && !panelChat.active && !animating) chatDrag={};
    chatStyled = on;
    styledChatScreen=screen;
    Entity* hud=find("MENU");
    const bool placeHud = hudDirty || hud!=lastHud || entering || !on || viewportChanged;
    lastHud=hud;
    // hud.cpp::add_main_menu_controls. Scale existing pictures; never call
    // GameMenuCreate or InventoryMenuCreate to restyle the chat.
    float pad = W * (10.f / 1024.f), step = H * (20.f / 768.f);
    float y = H * (10.f / 768.f), column = W - G;
    const char* names[] = {"MENU", "CHAT", "FRIENDS"};
    for (int i = 0; i < 3; ++i) {
        Entity* e = find(names[i]); if (!e) continue;
        bool fresh=originals.find(e)==originals.end();
        remember(e);
        if (!on) { restore(e); continue; }
        float p = i == 0 ? pad : W * (5.f / 1024.f);
        if (placeHud || fresh) {
            real::EntitySetScaleBySize(e, CL_Vec2f(column - 2*p, i == 0 ? H : column - 2*p), true, true);
            screenTopLeft(e, G + p, y);
            set(e,"qolBrowserHudHeight",Variant(vec(e,"size2d").y));
        }
        y += e->GetVar("qolBrowserHudHeight")->GetFloat() + step;
    }
    if (Entity* bg=find("AddMainMenuControlsBG")) {
        remember(bg);
        if (on) { size(bg,column,y);screenTopLeft(bg,G,0); } else restore(bg);
    }
    // The gem counter/hit target occupy the same native HUD column.
    if (Entity* bux = find("BuxEnt")) {
        remember(bux);
        if (on) screenPos(bux, W - 2 * W * (5.f / 1024.f), y); else restore(bux);
    }
    if (!on) if (Entity* gem=find("GemTouch")) restore(gem);
    chatDirty=false;
    if (firstBrowserLayout) {
        // The failed build could save stock heights without ever applying its
        // queued layout. Do not mistake those values for an edited browser UI.
        set(pref("qolBrowserChatHeight"),Variant(.2f));
        set(pref("qolBrowserChatLayoutVersion"),Variant(uint32_t(1)));
        n.save(real::GetApp());
    }
    if (world()) updateTouch();
}

void editorBorder(Entity* entity) {
    if (EntityComponent* render=n.component(entity,"RectRender",false)) {
        set(render->GetVar("bmpBorderFileName"),Variant(std::string("game/gui_box_white.rttex")));
        set(render->GetVar("borderColor"),Variant(uint32_t(0xccb887ff)));
    }
}

const char* kTargetLabels[]={"2 Left","1 Left","Here","1 Right","2 Right"};
std::string editorBadge(const ControlEditModel& model,int i) {
    if (i<4) return std::string(1, char('1'+i));
    const int kind=model.kind(i);
    std::string label=kControlLabels[kind];
    if (kind==kBuild && model.target(i)!=0) label+=std::string(" ")+kTargetLabels[model.target(i)+2];
    return label;
}

bool createEditorPreview(Editor& e,int i,Entity* stock) {
    Entity* group=n.rect(e.controlLayer,CL_Vec2f(0,0),CL_Vec2f(0,0),0,0);
    if (!group) return false;
    e.previewGroups[i]=group;
    auto create=[&] {
        e.previews[i]=createControlArt(group,"EditorPreview",e.model->kind(i),stock);
        if (!e.previews[i]) return false;
        e.previewGeometry[i]=read(e.previews[i]);
        set(e.previews[i],"alpha",Variant(.52f));
        for (Entity*& frame:e.frames[i]) {
            frame=n.rect(group,CL_Vec2f(0,0),CL_Vec2f(1,1),0,0);
            if (!frame) return false;
        }
        e.badgeBackgrounds[i]=n.rect(group,CL_Vec2f(0,0),CL_Vec2f(1,1),0x9f7d27d2u,0);
        if (!e.badgeBackgrounds[i]) return false;
        editorBorder(e.badgeBackgrounds[i]);
        e.badges[i]=real::CreateTextLabelEntity(group,"EditorBadge",0,0,editorBadge(*e.model,i));
        if (!e.badges[i]) return false;
        real::SetupTextEntity(e.badges[i],e.font,e.fontScale*.8f);
        set(e.badges[i],"alignment",Variant(uint32_t(ALIGNMENT_CENTER)));
        return true;
    };
    if (create()) return true;
    n.remove(e.controlLayer,group,true);
    e.previewGroups[i]=nullptr;
    return false;
}

void removeEditorPreview(Editor& e,int i) {
    if (e.previewGroups[i]) n.remove(e.controlLayer,e.previewGroups[i],true);
    for (int j=i+1;j<e.model->count();++j) {
        e.previewGroups[j-1]=e.previewGroups[j];
        e.previews[j-1]=e.previews[j];
        e.previewGeometry[j-1]=e.previewGeometry[j];
        e.frames[j-1]=e.frames[j];
        e.badgeBackgrounds[j-1]=e.badgeBackgrounds[j];
        e.badges[j-1]=e.badges[j];
    }
    e.model->remove(i);
}

void refreshFrames() {
    if (!editor || !editor->overlay || editor->closing) return;
    const float line=std::max(1.f,std::round(editor->H*.0014f));
    const float grip=std::max(10.f,2.f*std::round(editor->H*.010f));
    for (int i=0;i<editor->model->count();++i) {
        const Box b=editor->model->button_box(i);
        const bool selected=editor->model->selected(i);
        const uint32_t color=selected?0xdceef4d8u:0xacc7d28cu;
        auto& frames=editor->frames[i];
        place(editor->previews[i],b,editor->previewGeometry[i]);
        auto placeFrame=[&](int index,float x,float y,float w,float h,uint32_t tint) {
            pos(frames[index],x,y);
            size(frames[index],w,h);
            set(frames[index],"color",Variant(tint));
        };
        placeFrame(0,b.l,b.t,b.w(),b.h(),selected?0x9f7d2750u:0u);
        placeFrame(1,b.l,b.t,b.w(),line,color);
        placeFrame(2,b.l,b.b-line,b.w(),line,color);
        placeFrame(3,b.l,b.t,line,b.h(),color);
        placeFrame(4,b.r-line,b.t,line,b.h(),color);
        for (int corner=0;corner<4;++corner) {
            float x=corner&1?b.r:b.l, y=corner&2?b.b:b.t;
            placeFrame(5+corner,x-grip*.5f,y-grip*.5f,grip,grip,color);
        }
        Entity* background=editor->badgeBackgrounds[i];
        const float pad=editor->H*.012f;
        const CL_Vec2f measured=vec(editor->badges[i],"size2d");
        size(background,std::max(pad*2.6f,measured.x+pad),
             std::max(pad*2.6f,measured.y+pad*.65f));
        const CL_Vec2f badgeSize=vec(background,"size2d");
        const float half=badgeSize.x*.5f;
        const float badgeX=std::max(half,std::min(editor->W-half,b.cx()));
        const float badgeY=std::max(0.f,std::min(editor->H-badgeSize.y,b.t+editor->H*.01f));
        pos(background,badgeX-half,badgeY);
        pos(editor->badges[i],badgeX,badgeY+badgeSize.y*.5f-editor->H*.002f);
        set(background,"color",Variant(selected?0x2300beffu:0x9f7d27d2u));
    }
}

void refreshWidgets() {
    if (!editor) return;
    const auto& model=*editor->model;
    const unsigned buildMask=model.kind_mask(kBuild);
    const bool build=(model.selection() & buildMask)!=0;
    for (auto& w : editor->widgets) {
        if (w.action==SelectBuild) {
            n.checkBox(w.entity,buildMask!=0 && (model.selection() & buildMask)==buildMask,false);
            set(w.entity,"alpha",Variant(buildMask ? 1.f : .5f));
        } else if (w.action <= SelectAll) {
            const bool on=w.action==SelectAll ? model.selected_count()==model.count() : model.selected(w.action);
            n.checkBox(w.entity,on,false);
        } else if (w.action == MatchY || w.action == MatchSize) {
            set(w.entity,"alpha",Variant(model.selection() ? 1.f : .5f));
        } else if (w.action == RemoveControl) {
            set(w.entity,"alpha",Variant((model.selection() & ~15u) ? 1.f : .5f));
        } else if (w.action >= SetBuildTarget) {
            bool matches=build;
            for (int i=4;i<model.count();++i)
                if (model.selected(i) && model.kind(i)==kBuild && model.target(i)!=w.action-SetBuildTarget-2)
                    matches=false;
            set(w.background,"color",Variant(matches ? 0x7cb6d5ffu : 0xccb887ffu));
            set(w.entity,"alpha",Variant(build ? 1.f : .5f));
        } else if (w.action >= AddControl) {
            set(w.entity,"alpha",Variant(model.count()<kMaxControls ? 1.f : .5f));
        }
    }
}

void addEditorControl(Editor& e,int kind) {
    auto& model=*e.model;
    if (model.count()==kMaxControls) return;
    const int reference=kind==kBuild ? kPunch : kind;
    auto* stock=find(kControls[reference],find("TouchControlsBG"));
    const Box base=extraDefault(defaults,kind);
    const Box& original=model.button_box(reference);
    const float step=std::max(base.w(),base.h())+e.H*.016f;
    const float x=original.cx(),y=original.t-base.h()*.5f-e.H*.016f;
    Box best=extraBox(base,x,y,1.f,e.W,e.H);
    float score=std::numeric_limits<float>::max();
    for (int row=-2;row<=2;++row) for (int col=-4;col<=4;++col) {
        const Box candidate=extraBox(base,x+col*step,y+row*step,1.f,e.W,e.H);
        if (intersects(candidate,e.panelBounds)) continue;
        bool occupied=false;
        for (int i=0;i<model.count();++i)
            occupied|=intersects(candidate,model.button_box(i));
        const float dist=std::hypot(candidate.cx()-x,candidate.cy()-y);
        if (!occupied && dist<score) { best=candidate; score=dist; }
    }
    const int i=model.count();
    model.add(kind,base,best);
    if (createEditorPreview(e,i,stock)) model.select_only(i);
    else model.remove(i);
}

void action(int id) {
    if (!editor) return;
    auto& m = *editor->model;
    if (id < SelectAll) m.toggle(id);
    else if (id == SelectAll) {
        if (m.selected_count()==m.count()) m.select_none();
        else m.select_all();
    } else if (id == SelectBuild) {
        const unsigned buildMask=m.kind_mask(kBuild);
        const unsigned selection=m.selection();
        m.set_selection((selection & buildMask)==buildMask ? selection & ~buildMask : selection | buildMask);
    } else if (id == MatchY) m.match_y();
    else if (id == MatchSize) m.match_size();
    else if (id == ResetLayout || id == RemoveControl) {
        for (int i=m.count()-1;i>=4;--i)
            if (id==ResetLayout || m.selected(i)) removeEditorPreview(*editor,i);
        if (id==ResetLayout) m.reset();
    } else if (id == Done || id == Cancel) {
        editor->closing=true;
        closeRequested=id==Done ? 1 : 2;
    } else if (id < SetBuildTarget) addEditorControl(*editor,id-AddControl);
    else {
        for (int i=4;i<m.count();++i) if (m.selected(i) && m.kind(i)==kBuild) {
            m.set_target(i,id-SetBuildTarget-2);
            n.setText(editor->badges[i],editorBadge(m,i));
        }
    }
    refreshWidgets(); refreshFrames(); applyControls();
}
void handleEditorInput(VariantList* vl) {
    if (!editor || !editor->overlay || editor->closing || !vl) return;
    if (vl->Get(1).GetType() != Variant::TYPE_VECTOR2 || vl->Get(2).GetType() != Variant::TYPE_UINT32) return;
    int kind = n.message(vl), finger = vl->Get(2).GetUINT32();
    if (kind < 0 || kind > 2 || finger < 0 || finger > 10) return;
    // Capture every pointer while editing, including outside the frames, before
    // native handlers run. It cannot reach inventory, movement or world actions.
    void* touch=n.getTouch(real::GetApp(),finger);
    if (!touch) return;
    n.claim(touch,true,editor->overlay);
    editor->captured[finger]=true;
    auto& e = *editor; auto& m = *e.model;
    CL_Vec2f p = vl->Get(1).GetVector2();
    if (kind == 0) {
        if (e.finger >= 0) return;
        e.finger = finger; e.start = p; e.moved = false; e.hit = e.corner = e.widget = -1;
        for (int i = 0; i < int(e.widgets.size()); ++i) if (contains(e.widgets[i].bounds, p)) { e.widget = i; return; }
        if (contains(e.panelBounds,p)) return;
        float radius=std::max(12.f,e.H*.022f);
        for (int pass = 0; pass < 2 && e.hit < 0; ++pass) for (int i = m.count()-1; i >= 0 && e.hit < 0; --i) {
            if (pass == 0 && !m.selected(i)) continue;
            if (pass == 1 && m.selected(i)) continue;
            const Box& b=m.button_box(i);
            for (int k = 0; k < 4; ++k) {
                CL_Vec2f c(k&1 ? b.r : b.l, k&2 ? b.b : b.t);
                if (std::hypot(p.x-c.x,p.y-c.y) <= radius) { e.hit=i; e.corner=k; break; }
            }
            if (e.hit < 0 && contains(b,p)) e.hit=i;
        }
        if (e.hit >= 0) {
            e.selected = m.selected(e.hit);
            if (!e.selected) m.select_only(e.hit);
            m.begin_gesture();
            const Box& b = m.button_box(e.hit); e.centre = {b.cx(),b.cy()};
            e.distance = std::max(1.f,std::hypot(b.w()*.5f,b.h()*.5f));
            refreshWidgets(); refreshFrames();
        }
    } else if (e.finger == finger) {
        if (kind == 2) {
            if (std::hypot(p.x-e.start.x,p.y-e.start.y) > e.H * .012f) e.moved=true;
            if (!e.moved || e.hit < 0) return;
            if (e.corner >= 0) m.resize_to(std::hypot(p.x-e.centre.x,p.y-e.centre.y)/e.distance);
            else m.move_to(p.x-e.start.x,p.y-e.start.y);
            refreshFrames(); applyControls();
        } else if (kind == 1) {
            int widget = e.widget, hit = e.hit; e.finger = -1;
            if (widget >= 0 && !e.moved && contains(e.widgets[widget].bounds,p)) action(e.widgets[widget].action);
            else if (hit >= 0 && e.corner < 0 && !e.moved && e.selected && contains(m.button_box(hit),p)) {
                m.toggle(hit); refreshWidgets(); refreshFrames();
            }
        }
    }
}
void editorInput(VariantList* args) {
    if (!editor || !editor->overlay || editor->closing || !args) return;
    const bool firstTouch=editor->firstTouch &&
        args->Get(1).GetType()==Variant::TYPE_VECTOR2 &&
        args->Get(2).GetType()==Variant::TYPE_UINT32;
    if (firstTouch) markEditorStep(EditorStep::FirstTouch);
    handleEditorInput(args);
    if (firstTouch) {
        editor->firstTouch=false;
        if (editor->firstFrame) markEditorStep(EditorStep::FirstFrame);
        else clearEditorStep();
    }
}
std::array<Entity*,11> overlapOwners{};
EntityComponent* priorityControl=nullptr;
int priorityKind=-1;
unsigned priorityFinger=0;

void clearPriorityInput(VariantList*) {
    priorityControl=nullptr;
}
void arcadeInput(EntityComponent* component,VariantList* args) {
    if (component==priorityControl && args &&
        args->Get(2).GetType()==Variant::TYPE_UINT32 &&
        args->Get(2).GetUINT32()==priorityFinger && n.message(args)==priorityKind) return;
    n.arcadeInput(component,args);
}

Entity* createChatInput(bool keyboardAlreadyOpen) {
    Entity* grab=find("ConsoleGrab");
    Entity* previous=find("ConsoleInputBG");
    const float heightBefore=grab?vec(grab,"pos2d").y:0.f;
    Entity* created=n.createChatInput(keyboardAlreadyOpen);
    if (grab && find("ConsoleGrab")==grab) if (Entity* input=find("ConsoleInputBG")) {
        if (input!=previous)
            chatComposer={input,grab,std::max(0.f,vec(grab,"pos2d").y-heightBefore),false};
    }
    return created;
}
void restoreAfterTyping() {
    if (!chatComposer.input || find("ConsoleInputBG")==chatComposer.input) return;
    const ChatComposer closed=chatComposer;
    chatComposer={};
    if (!enabled() && !handlesEnabled() && !closed.preserveOnClose) return;
    Entity* grab=find("ConsoleGrab");
    if (!grab || grab!=closed.grab) return;
    const CL_Vec2f current=vec(grab,"pos2d");
    const float restored=std::max(0.f,current.y-closed.lift);
    if (panelChat.active) panelChat.height=restored/height();
    else if (connecting) connectionHeight=restored/height();
    pos(grab,current.x,restored);
    if (enabled() && chatStyled && laidOutChatInput)
        resizeBrowserLog(grab,find("LogRectBG"));
}
void killChatInput(bool collapseLog) {
    if (collapseLog) chatComposer={};
    n.killChatInput(collapseLog);
    restoreAfterTyping();
}

Entity* stockPauseWithChat() {
    if (enabled() || !menuChatSession || panelChat.dialog || !panelChatEnabled()) return nullptr;
    if (find("OptionsMenu") || find("OptionsPage")) return nullptr;
    return find("PauseMenu");
}

bool pressPauseChat(int kind,unsigned finger,const CL_Vec2f& point,void* track) {
    if (kind!=0 && pauseChatFinger!=static_cast<int>(finger)) return false;
    Entity* pause=stockPauseWithChat();
    Entity* chat=pause ? find("CHAT") : nullptr;
    const bool hit=chat && shown(chat) && contains(box(chat),point);
    if (kind==0) {
        if (!hit || pauseChatFinger>=0) return false;
        pauseChatFinger=finger;
    } else if (!pause) {
        pauseChatFinger=-1;
        return false;
    }
    n.claim(track,true,pause);
    if (kind==1) {
        pauseChatFinger=-1;
        if (hit && world()) {
            if (!find("ConsoleInputBox")) createChatInput(false);
            if (Entity* input=find("ConsoleInputBox")) n.activateChatInput(input);
        }
    }
    return true;
}

void sendPacket(int type,const std::string& message,void* peer) {
    static const std::string respawn="action|respawn\n";
    // Match only a complete chat command. The native submit handler still
    // clears the input and closes the keyboard after sending it.
    const auto matchesChatCommand=[&](const char* command) {
        if (type!=2) return false;
        constexpr char prefix[]="action|input\n";
        const size_t start=sizeof(prefix)-1;
        if (message.compare(0,start,prefix)!=0) return false;
        const size_t field=start+(start<message.size() && message[start]=='|');
        if (message.compare(field,5,"text|")!=0) return false;
        const size_t len=std::strlen(command);
        const size_t end=field+5+len;
        return message.compare(field+5,len,command)==0 &&
            (message.size()==end || (message.size()==end+1 && message[end]=='\n'));
    };
#ifdef __ANDROID__
    if (matchesChatCommand("/tiles")) {
        pendingTilesDelete.clear();
        tilesRequestWorld=world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr;
        if(!tilesRequestWorld)real::LogToConsole("Enter a world to use /tiles.");
        return;
    }
    if (matchesChatCommand("/music")) {
        musicForm=MusicForm::Library;
        musicRequestWorld=world()?real::GetApp()->GetGameLogic()->m_pWorld:nullptr;
        return;
    }
#endif
    if (matchesChatCommand("/weather")) {
        requestWeather(kOpenWeatherDialog);
        return;
    }
    if (matchesChatCommand("/items")) {
        requestWardrobe(kOpenWardrobe);
        return;
    }
    if (matchesChatCommand("/effects")) {
        requestWardrobe(kOpenPunchEffects);
        return;
    }
    const bool command=matchesChatCommand("/respawn");
    const bool useCommand=command && peer && world();
    if (useCommand) chatComposer.preserveOnClose=true;
    if (menuChatSession && peer && (useCommand || (type==2 && message==respawn)))
        menuRespawnPending=true;
    n.sendPacket(type,useCommand?respawn:message,peer);
}

void grabEnd(VariantList* vl);

bool dragTemporaryChat(int kind,unsigned finger,const CL_Vec2f& point,void* track) {
    const bool webChat=enabled();
    const bool usePanelChat=(panelChat.dialog || menuChatSession) && panelChatEnabled();
    if (panelChat.dialog && !usePanelChat) return false;
    const bool stockPause=!webChat && !panelChat.dialog && stockPauseWithChat();
    const bool stockPanel=!webChat && usePanelChat && (panelChat.dialog || stockPause);
    const bool webOptions=webChat && chatStyled && !usePanelChat && menuChatSession &&
        !panelChat.dialog && (find("OptionsMenu") || find("OptionsPage"));
    if (chatScreen()==ChatScreen::WorldSelect) return false;
    const bool directDrag=stockPanel || webOptions;
    if (!directDrag && (!webChat || !chatStyled ||
        (!(panelChat.active && usePanelChat) && styledChatScreen!=ChatScreen::Connection))) return false;
    if (kind!=0 && (!chatDrag.grab || chatDrag.finger!=finger)) return false;
    Entity* grab=find("ConsoleGrab");
    Entity* parent=find("ConsoleLogParent");
    if (chatDrag.grab!=grab || (kind==0 && chatDrag.finger==finger)) chatDrag={};
    if (!grab || !parent) return false;
    const float H=height();
    float& target=panelChat.active ? panelChat.height : connectionHeight;
    if (kind==0) {
        Box bounds=box(grab);
        const Rectf padding=grab->GetVar("touchPadding")->GetRect();
        bounds.l-=padding.left;
        bounds.r+=padding.right;
        bounds.t-=padding.top;
        bounds.b+=padding.bottom;
        if (chatDrag.grab || (!panelChat.active && !shown(grab)) || !contains(bounds,point)) return false;
        const float current=vec(grab,"pos2d").y;
        chatDrag={grab,finger,point,current,false,target<=.01f};
        if (animatedChatGrab==grab) {
            n.removeComponent(grab,kChatInterpolator);
            animatedChatGrab=nullptr;
            target=current/H;
        }
    } else if (!chatDrag.grab || chatDrag.finger!=finger) {
        return false;
    }
    n.claim(track,true,parent);
    if (kind!=0) {
        const float delta=point.y-chatDrag.start.y;
        const bool moved=std::abs(delta)>4.f ||
            (!directDrag && std::abs(point.x-chatDrag.start.x)>4.f);
        if (directDrag && moved && !chatDrag.moved) {
            // Let the finger take over from the native panel position tween.
            chatDrag.startHeight=vec(grab,"pos2d").y;
            n.removeComponent(grab,kChatInterpolator);
        }
        chatDrag.moved|=moved;
        if (chatDrag.moved) {
            const float low=info(0x88), high=info(0x84);
            const bool nativeRange=high>low;
            const float y=std::max(nativeRange && (directDrag || !panelChat.active)?low:0.f,
                std::min(chatDrag.startHeight+delta,nativeRange?high:H*.6f));
            if (directDrag) pos(grab,vec(grab,"pos2d").x,y);
            else target=y/H;
        } else if (kind==1 && stockPause) {
            const float y=chatDrag.startHeight<=H*.01f ?
                H*(panelChat.before>.01f?panelChat.before:.2f):0.f;
            const CL_Vec2f targetPos(vec(grab,"pos2d").x,y);
            n.morph(grab,kChatPosition,targetPos,500,1,0);
        } else if (kind==1 && !stockPanel && panelChat.active) {
            target=chatDrag.wasCollapsed ? (panelChat.before>.01f?panelChat.before:.2f) : 0.f;
            animateChat(grab,target);
        }
        if (kind==1) {
            if (webOptions && chatDrag.moved) grabEnd(nullptr);
            chatDrag={};
        }
    }
    return true;
}

thread_local bool dispatchingPickerControl=false;
thread_local bool dispatchingPickerWorldTouch=false;

bool dialogIsOpen(GameLogicComponent* logic) {
    return !dispatchingPickerControl && !dispatchingPickerWorldTouch && n.dialogIsOpen(logic);
}

EntityComponent* activeLevelTouch=nullptr;
Entity* levelTouchEntity=nullptr;
std::string levelTouchName;
boost::signals2::scoped_connection levelTouchEntityRemoved;
void rememberLevelTouch(EntityComponent* component,Entity* owner) {
    if (!component || !owner || (component==activeLevelTouch && owner==levelTouchEntity)) return;
    activeLevelTouch=component;
    levelTouchEntity=owner;
    levelTouchName=component->GetName();
    levelTouchEntityRemoved=owner->sig_onRemoved.connect([](Entity*) {
        activeLevelTouch=nullptr;
        levelTouchEntity=nullptr;
    });
}
void levelTouchAdded(EntityComponent* component,Entity* owner) {
    n.levelTouchAdded(component,owner);
    rememberLevelTouch(component,owner);
}
void levelTouchRemoved(EntityComponent* component) {
    if (component==activeLevelTouch) {
        activeLevelTouch=nullptr;
        levelTouchEntity=nullptr;
        levelTouchEntityRemoved.disconnect();
    }
    n.levelTouchRemoved(component);
}

EntityComponent* findLevelTouch(Entity* entity) {
    for (const char* name:{"LevelTouch","LevelTouchComponent"})
        if (auto* component=n.component(entity,name,false)) return component;
    for (Entity* child:*entity->GetChildren())
        if (auto* component=findLevelTouch(child)) return component;
    return nullptr;
}

void placeSelectedBlock(RuntimeControl& control) {
    auto* logic=real::GetApp()->GetGameLogic();
    if (!logic || !control.buildWorld || logic->m_pWorld!=control.buildWorld ||
        !n.localPlayer || n.nativeUI() || n.dialogIsOpen(logic)) return;
    // The selected item is the same one used by the stock level-touch handler.
    int tool;
    std::memcpy(&tool,reinterpret_cast<const unsigned char*>(logic)+0x288,sizeof(tool));
    if (tool<=0 || tool==18 || tool==32 || tool==9638) return;
    const auto* avatar=n.localPlayer(logic);
    if (!avatar) {
        control.buildTiles.reset();
        return;
    }
    const auto& map=logic->m_pWorld->m_tiles;
    BuildTile tile;
    if (!buildTarget(avatar->m_vPos.x,avatar->m_vPos.y,avatar->m_vSize.x,avatar->m_vSize.y,
                     control.layout.target,map.m_sizeX,map.m_sizeY,tile)) {
        control.buildTiles.reset();
        return;
    }
    if (!control.buildTiles.enter(tile)) return;
    EntityComponent* component=activeLevelTouch;
    if (!levelTouchEntity || n.component(levelTouchEntity,levelTouchName,false)!=component)
        component=findLevelTouch(root());
    if (component)
        n.levelTouch(component,CL_Vec2f(buildTileCenter(tile.x),buildTileCenter(tile.y)),true);
    else
        control.buildTiles.reset();
}

void stopBuild(RuntimeControl& control) {
    control.finger=-1;
    control.buildWorld=nullptr;
    control.buildTiles.reset();
    placeRuntimeControl(control);
}

void updateHeldBuildControls() {
    if (std::none_of(runtimeControls.begin(),runtimeControls.end(),
                     [](const RuntimeControl& control) { return control.buildWorld!=nullptr; })) return;
    auto* logic=world() ? real::GetApp()->GetGameLogic() : nullptr;
    const bool playing=logic && !editor && !menuOpen() && !n.nativeUI() && !n.dialogIsOpen(logic);
    for (size_t i=0;i<runtimeControls.size();++i) {
        auto& control=runtimeControls[i];
        if (!control.buildWorld) continue;
        if (!playing || logic->m_pWorld!=control.buildWorld ||
            overlapOwners[control.finger]!=control.entity) stopBuild(control);
        else placeSelectedBlock(control);
    }
}

void levelTouch(void* component,const CL_Vec2f& worldPoint,bool firstPress) {
    auto* level=static_cast<EntityComponent*>(component);
    rememberLevelTouch(level,level->GetParent());
#ifdef __ANDROID__
    const auto& preview=music_android::preview;
    if(preview.sheets && world() && worldPoint.x>=0 && worldPoint.y>=0 &&
       worldPoint.x<8192 && worldPoint.y<8192) {
        auto* logic=real::GetApp()->GetGameLogic();
        int tool;
        // Exact 4.03 LevelTouchComponent reads the selected item at +0x288.
        std::memcpy(&tool,reinterpret_cast<const unsigned char*>(logic)+0x288,sizeof(tool));
        if(tool==32 || tool==9638) {
            const auto& map=logic->m_pWorld->m_tiles;
            const int x=static_cast<int>(worldPoint.x/32.f),y=static_cast<int>(worldPoint.y/32.f);
            const size_t index=static_cast<size_t>(y)*map.m_sizeX+x;
            if(x<map.m_sizeX && y<map.m_sizeY && index<map.m_tiles.size()) {
                const auto& tile=map.m_tiles[index];
                const int target=preview.wrenchTarget(logic->m_pWorld,tool,worldPoint.x,worldPoint.y,
                                                      tile.m_itemID,tile.m_itemBGID);
                if(target>=0) {
                    if(firstPress && !n.nativeUI() && !n.dialogIsOpen(logic) && !menuOpen() && !editor) {
                        musicTile=target;
                        musicForm=MusicForm::Tile;
                        musicRequestWorld=logic->m_pWorld;
                    }
                    return;
                }
            }
        }
    }
#endif
    bool passThrough=false;
    bool sidePicker=wardrobeDialog;
#ifdef __ANDROID__
    sidePicker=sidePicker||(musicDialog&&!musicHasForm())||tilesDialog;
    const bool rightPicker=musicDialog||tilesDialog;
#else
    const bool rightPicker=musicDialog;
#endif
    if (sidePicker && localPickerOpen() && !n.nativeUI()) {
        // OnTouchStart and OnOverMove write the screen point used by the
        // native tap and hold handlers before converting it to world space.
        float screenX;
        std::memcpy(&screenX,static_cast<const unsigned char*>(component)+0xbc,sizeof(screenX));
        const float panelLeft=rightPicker ? box(localPreviewDialog).l : width()*.5f;
        passThrough=screenX>=0.f && screenX<panelLeft;
    }
    const bool previous=dispatchingPickerWorldTouch;
    dispatchingPickerWorldTouch=passThrough;
    n.levelTouch(component,worldPoint,firstPress);
    dispatchingPickerWorldTouch=previous;
}

void prioritizeInput(VariantList* args) {
    clearPriorityInput(args);
    if (editor) { editorInput(args); return; }
    if (!args || args->Get(1).GetType()!=Variant::TYPE_VECTOR2 ||
        args->Get(2).GetType()!=Variant::TYPE_UINT32) return;
    const int kind=n.message(args);
    const unsigned finger=args->Get(2).GetUINT32();
    if (kind<0 || kind>2 || finger>=overlapOwners.size()) return;
    Entity*& owner=overlapOwners[finger];
    if (kind==0) {
        for (auto& control:runtimeControls)
            if (control.buildWorld && control.finger==static_cast<int>(finger)) stopBuild(control);
        owner=nullptr;
    }
    const bool picker=localPickerOpen();
    const CL_Vec2f point=args->Get(1).GetVector2();
    std::array<Entity*,4> buttons{};
    const bool controls=(owner || picker || overlapEnabled() || !runtimeControls.empty()) &&
        world() && controlEntities(buttons);
    RuntimeControl* extra=nullptr;
    if (controls && owner) {
        for (auto& control:runtimeControls) if (control.entity==owner) extra=&control;
    } else if (controls && !runtimeControls.empty() && kind==0 && !menuOpen() && !n.nativeUI()) {
        const bool overChat=meetsChat(visibleChatBounds(),[&](const Box& chat) { return contains(chat,point); });
        if (picker || overlapEnabled() || !overChat) {
            for (auto it=runtimeControls.rbegin();it!=runtimeControls.rend();++it) {
                if (it->entity && runtimeControlShown(buttons,it->layout.kind) &&
                    contains(it->bounds,point)) {
                    extra=&*it;
                    break;
                }
            }
        }
    }
    const bool pickerControl=picker && controls && (extra || owner || (kind==0 &&
        std::any_of(buttons.begin(),buttons.end(),[&](Entity* button) {
            return shown(button) && contains(box(button),point);
        })));
    if (!extra && !pickerControl && (menuChatSession || connecting || panelChat.active || panelChat.dialog ||
         chatDrag.grab || pauseChatFinger>=0) && (kind==0 || chatDrag.grab || pauseChatFinger>=0)) {
        if (void* track=n.getTouch(real::GetApp(),finger)) {
            if (pressPauseChat(kind,finger,point,track) || dragTemporaryChat(kind,finger,point,track)) return;
        }
    }
    if (!controls || (owner && !extra && std::find(buttons.begin(),buttons.end(),owner)==buttons.end())) {
        owner=nullptr;
        return;
    }
    if (extra) owner=extra->entity;
    else if (!owner) {
        if (kind!=0 || (!picker && !overlapEnabled())) return;
        for (auto it=buttons.rbegin();it!=buttons.rend();++it) {
            if (shown(*it) && contains(box(*it),point)) { owner=*it; break; }
        }
        if (owner && !picker && (!meetsChat(visibleChatBounds(),[&](const Box& chat) { return contains(chat,point); }) ||
                      menuOpen())) owner=nullptr;
    }
    if (!owner) return;
    void* track=n.getTouch(real::GetApp(),finger);
    if (!track) { owner=nullptr; return; }
    if (extra && extra->layout.kind==kBuild) {
        n.claim(track,true,owner);
        if (kind==0 && extra->finger<0) {
            extra->finger=finger;
            extra->buildWorld=real::GetApp()->GetGameLogic()->m_pWorld;
            extra->buildTiles.reset();
            placeRuntimeControl(*extra);
            placeSelectedBlock(*extra);
        } else if (kind==1 && extra->finger==static_cast<int>(finger)) {
            stopBuild(*extra);
        }
        if (kind==1) owner=nullptr;
        return;
    }
    Entity* stock=extra ? buttons[extra->layout.kind] : owner;
    EntityComponent* receiver=n.component(stock,"TouchHandlerArcade",false);
    if (!receiver) {
        if (extra) n.claim(track,true,owner);
        if (!extra || kind==1) owner=nullptr;
        return;
    }

    // The visible box already won hit testing. Enter the original arcade
    // state machine using its cached 4.03 click rectangle (UpdateTouchArea).
    const auto* data=reinterpret_cast<const unsigned char*>(receiver);
    Box nativeBounds;
    int activeFinger;
    std::memcpy(&nativeBounds,data+0xe0,sizeof(nativeBounds));
    std::memcpy(&activeFinger,data+0xf0,sizeof(activeFinger));
    const Box bounds=extra ? extra->bounds : box(owner);
    if (bounds.w()<=0 || bounds.h()<=0) { owner=nullptr; return; }
    CL_Vec2f local(nativeBounds.l+(point.x-bounds.l)*nativeBounds.w()/bounds.w(),
                   nativeBounds.t+(point.y-bounds.t)*nativeBounds.h()/bounds.h());
    if (kind==0) {
        if (activeFinger<0 && !receiver->GetVar("disabled")->GetUINT32()) {
            const bool previous=dispatchingPickerControl;
            dispatchingPickerControl=pickerControl;
            n.arcadeStart(receiver,local,finger);
            dispatchingPickerControl=previous;
            std::memcpy(&activeFinger,data+0xf0,sizeof(activeFinger));
        }
        if (activeFinger!=static_cast<int>(finger) && !extra) { owner=nullptr; return; }
    } else if (activeFinger==static_cast<int>(finger)) {
        const bool previous=dispatchingPickerControl;
        dispatchingPickerControl=pickerControl;
        if (kind==1) n.arcadeEnd(receiver,local,finger);
        else n.arcadeMove(receiver,local,finger);
        dispatchingPickerControl=previous;
    }
    if (extra) {
        std::memcpy(&activeFinger,data+0xf0,sizeof(activeFinger));
        const int pressed=kind!=1 && activeFinger==static_cast<int>(finger) ? activeFinger : -1;
        if ((pressed>=0 || extra->finger==static_cast<int>(finger)) && pressed!=extra->finger) {
            extra->finger=pressed;
            placeRuntimeControl(*extra);
        }
    }
    // Keep the claim through release, including when native move ended the press.
    n.claim(track,true,stock);
    priorityControl=receiver;
    priorityKind=kind;
    priorityFinger=finger;
    if (kind==1) owner=nullptr;
}

Entity* button(Entity* parent, const char* name, const char* text, float x, float y, unsigned font, float fs, uint32_t color) {
    Entity* b = real::CreateTextButtonEntity(parent,name,x,y,text,false,0,"",false,"",true,false);
    real::SetupTextEntity(b,font,fs);
    SetTextShadowColor(b,150);
    real::AddBMPRectAroundEntity(b,color,color,height()*.009f,true,fs,font,false);
    return b;
}
void openEditor() {
    openRequested=false;
    if (editor || !world()) { clearEditorStep(); return; }
    markEditorStep(EditorStep::ReadControls);
    Entity* options=find("OptionsMenu");
    std::array<Entity*,4> controls;
    if (!options || !controlEntities(controls)) { clearEditorStep(); return; }
    updateTouch();
    editor.reset(new Editor);
    Editor& e = *editor;
    e.W=width(); e.H=height();
    e.model.reset(new ControlEditModel(defaults,savedLayout,e.W,e.H));
    Entity* gui = find("GUI"); if (!gui) gui=root();
    markEditorStep(EditorStep::CreateRoot);
    e.overlay=n.rect(gui,CL_Vec2f(0,0),CL_Vec2f(e.W,e.H),0,0);
    if (!e.overlay) { editor.reset(); clearEditorStep(); return; }
    // The default name uses the game's statically stored empty string. The
    // mod's std::string::assign recognizes a different empty string and would
    // try to delete the game's static storage. Rename through the game.
    markEditorStep(EditorStep::NameRoot);
    n.setName(e.overlay,"QOLControlEditor");
    auto abortOpen=[&] {
        Entity* overlay=e.overlay;
        editor.reset();
        n.remove(gui,overlay,true);
        clearEditorStep();
    };
    markEditorStep(EditorStep::CreateFrames);
    e.controlLayer=n.rect(e.overlay,CL_Vec2f(0,0),CL_Vec2f(0,0),0,0);
    if (!e.controlLayer) { abortOpen(); return; }
    real::GetFontAndScaleToFitThisLinesPerScreenY(e.font,e.fontScale,17);
    e.fontScale*=.6f;
    const unsigned font=e.font;
    const float fs=e.fontScale;
    for (int i=0;i<4;++i) {
        e.gameplayRenderers[i]=n.component(controls[i],"OverlayRender",false);
        if (!createEditorPreview(e,i,controls[i])) { abortOpen(); return; }
    }
    for (const ExtraControl& extra:loadExtraControls()) {
        const Box base=extraDefault(defaults,extra.kind);
        const int i=e.model->count();
        e.model->add(extra.kind,base,extraBox(base,extra.x*e.W,extra.y*e.H,extra.scale,e.W,e.H),extra.target);
        if (!createEditorPreview(e,i,controls[extra.kind==kBuild?kPunch:extra.kind])) {
            abortOpen();
            return;
        }
    }

    markEditorStep(EditorStep::CreateLabels);
    // Use native checkbox artwork and dialog borders for the editor panel.
    const float fraction=std::max(.45f,std::min(.70f,.50f+(2.f-e.W/e.H)*.45f));
    const float panelWidth=e.W*fraction;
    const float panelHeight=e.H*.295f;
    const float pad=e.H*.012f;
    const float panelX=(e.W-panelWidth)*.5f;
    const float left=panelX+pad;
    float top=e.H*.025f;
    if (Entity* grab=find("ConsoleGrab")) top=std::max(top,box(grab).b+pad);
    top=std::min(top,e.H-panelHeight);
    e.panelBounds={panelX,top,panelX+panelWidth,top+panelHeight};
    Entity* panel=n.rect(e.overlay,CL_Vec2f(panelX,top),CL_Vec2f(panelWidth,panelHeight),0x9f7d27d2u,0);
    if (!panel) { abortOpen(); return; }
    n.setName(panel,"EditorBar");
    editorBorder(panel);
    Entity* title=real::CreateTextLabelEntity(e.overlay,"EditorTitle",e.W*.5f,top+pad,"Edit controls");
    if (!title) { abortOpen(); return; }
    real::SetupTextEntity(title,font,fs*1.15f);
    set(title,"alignment",Variant(uint32_t(ALIGNMENT_UPPER_CENTER)));
    const char* labels[]={"1","2","3","4","Build","All"};
    const int selectionActions[]={kLeft,kRight,kJump,kPunch,SelectBuild,SelectAll};
    const int selectionColumns=sizeof(labels)/sizeof(labels[0]);
    const float cell=(panelWidth-2*pad)/selectionColumns;
    for (int i=0;i<selectionColumns;++i) {
        const float y=top+e.H*.059f;
        Entity* check=n.createCheckBox(e.overlay,std::string("chip")+labels[i],labels[i],
                                          0,y,false,font,fs,true,"",false,"");
        if (!check) { abortOpen(); return; }
        const float x=left+cell*i;
        float rowWidth=vec(check,"size2d").x;
        if (Entity* label=find(std::string("_textchip")+labels[i],check))
            rowWidth+=vec(label,"size2d").x+pad*.8f;
        pos(check,x+(cell-rowWidth)*.5f,y);
        e.widgets.push_back({check,{x,y-pad,x+cell,y+e.H*.057f},selectionActions[i]});
    }
    auto toolbar=[&](const std::string& text,int id,int col,int columns,float row) {
        const float span=(panelWidth-2*pad)/columns;
        const float x=left+span*col+pad*.26f;
        const float y=top+e.H*row;
        const float bw=span-pad*.52f;
        const float bh=e.H*.047f;
        Entity* bg=nullptr;
        if (id>=0) {
            bg=n.rect(e.overlay,CL_Vec2f(x,y),CL_Vec2f(bw,bh),id==Cancel?0x0703f0ffu:0xccb887ffu,0);
            if (!bg) return false;
            editorBorder(bg);
        }
        Entity* label=real::CreateTextLabelEntity(e.overlay,text,x+bw*.5f,y,text);
        if (!label) return false;
        real::SetupTextEntity(label,font,fs);
        const float textWidth=vec(label,"size2d").x;
        if (textWidth>bw-pad) real::SetupTextEntity(label,font,fs*(bw-pad)/textWidth);
        set(label,"alignment",Variant(uint32_t(ALIGNMENT_CENTER)));
        pos(label,x+bw*.5f,y+bh*.5f-e.H*.002f);
        if (id>=0) e.widgets.push_back({label,{x,y,x+bw,y+bh},id,bg});
        return true;
    };
    for (int i=0;i<=kBuild;++i)
        if (!toolbar(std::string("+ ")+kControlLabels[i],AddControl+i,i,5,.116f)) { abortOpen(); return; }
    if (!toolbar("Build target",-1,0,6,.173f)) { abortOpen(); return; }
    for (int i=0;i<5;++i)
        if (!toolbar(kTargetLabels[i],SetBuildTarget+i,i+1,6,.173f)) { abortOpen(); return; }
    const char* acts[]={"Match Y","Match size","Reset","Done","Cancel","Remove"};
    for (int i=0;i<6;++i)
        if (!toolbar(acts[i],MatchY+i,i,6,.230f)) { abortOpen(); return; }
    markEditorStep(EditorStep::LayoutWidgets);
    refreshWidgets();
    refreshFrames();
    // Native child widgets have their own alpha. Remove the Options tree
    // after staging succeeds and rebuild it on Done/Cancel like the web editor.
    markEditorStep(EditorStep::SuspendOptions);
    Entity* parent=options->GetParent();
    if (!parent || !n.remove(parent,options,true)) { abortOpen(); return; }
    markEditorStep(EditorStep::ObserveLifetime);
    e.removed=e.overlay->sig_onRemoved.connect([](Entity*) {
        if (editor) { editor->overlay=nullptr; closeRequested=2; }
    });
    for (int i=0;i<4;++i) {
        EntityComponent* input=n.component(controls[i],"TouchHandlerArcade",false);
        if (!input) continue;
        e.gameplayInputs[i]=input;
        Variant* disabled=input->GetVar("disabled");
        e.gameplayInputDisabled[i]=disabled->GetUINT32();
        set(disabled,Variant(uint32_t(1)));
    }
    applyControls();
    markEditorStep(EditorStep::FirstFrame);
}
void closeEditor(bool save, bool reopen) {
    if (!editor) return;
    markEditorStep(EditorStep::Close);
    if (save) saveTuning(editor->model->tuning(),editor->model.get());
    // Cancel never wrote preferences; restoring uses the saved initial tuning.
    editor->removed.disconnect();
    Entity* overlay=editor->overlay;
    for (int i=0;i<11;++i) if (editor->captured[i])
        if (void* touch=n.getTouch(real::GetApp(),i)) n.claim(touch,false,nullptr);
    std::array<Entity*,4> buttons;
    if (controlEntities(buttons)) for (int i=0;i<4;++i) {
        EntityComponent* input=n.component(buttons[i],"TouchHandlerArcade",false);
        if (input && input==editor->gameplayInputs[i])
            set(input->GetVar("disabled"),Variant(editor->gameplayInputDisabled[i]));
    }
    editor.reset(); closeRequested=0;
    if (overlay && overlay->GetParent()) n.remove(overlay->GetParent(),overlay,true);
    if (world()) updateTouch();
    if (reopen && world() && !find("OptionsMenu")) {
        Entity* gui=find("GUI"); real::OptionsMenuCreate(gui?gui:root(),false);
    }
    clearEditorStep();
}
void back(VariantList* vl) {
    if (editor) { editor->closing=true; closeRequested=2; return; }
    n.back(vl);
}
void logChanged(Variant* value) {
    if (layingOutChat) return;
    if (enabled() && chatStyled) {
        // Coalesce native tween writes and drag input after the native update.
        if (connecting || styledChatScreen==ChatScreen::WorldSelect || panelChat.active || animatedChatGrab) return;
        if (find("LogRectBG")!=styledLog) { n.logChanged(value); return; }
        resizeBrowserLog(find("ConsoleGrab"),styledLog);
        if (world()) updateTouch();
    } else {
        n.logChanged(value);
        if (!enabled() && world() && !pref(kOverlapChat)->GetUINT32() &&
            (!runtimeControls.empty() || !loadTuning().is_default()))
            updateTouch();
    }
}
void grabEnd(VariantList* vl) {
    if (panelChat.active) return;
    n.grabEnd(vl);
    if (enabled() && chatStyled && chatScreen()==ChatScreen::World) {
        if (Entity* g=find("ConsoleGrab")) {
            resizeBrowserLog(g,find("LogRectBG"));
            set(pref("qolBrowserChatHeight"),Variant(vec(g,"pos2d").y/height()));
        }
        n.save(real::GetApp());
    }
}

void update(VariantList*) {
    if (!ready || !root()) { activeBackpackOverlay=nullptr; return; }
    const bool chatOn=enabled(), handlesOn=handlesEnabled();
    if (!layoutSwitchGrab && (!chatOn || (!connecting && styledChatScreen!=ChatScreen::WorldSelect &&
        !panelChat.active && !panelChat.dialog &&
        !menuChatSession && !animatedChatGrab))) chatLayout(chatOn);
    EntityComponent* backpackOverlay=nullptr;
    if (handlesOn || handlesStyled) {
        Entity* grab=find("ConsoleGrab");
        styleHandle(grab,handlesOn);
        Entity* backpack=inventoryHandle();
        styleHandle(backpack,handlesOn);
        if (handlesOn && backpack)
            backpackOverlay=n.component(backpack,"OverlayRender",false);
        if (grab) info(0x44)=vec(grab,"size2d").y;
        if (handlesStyled!=handlesOn && world()) updateTouch();
        handlesStyled=handlesOn;
    }
    if (backpackOverlay!=activeBackpackOverlay) horizontalBackpackSurface=nullptr;
    activeBackpackOverlay=backpackOverlay;
    // Native RenderBux initializes GemTouch on its first render. Fit the whole
    // visible column after that native write, without touching button visuals.
    if (chatStyled && !connecting) if (Entity* hud=find("GameMenu"))
      if (Entity* gem=find("GemTouch",hud)) if (Entity* bux=find("BuxEnt",hud)) {
        if (vec(gem,"size2d").x<=0 && originals.find(gem)==originals.end()) return;
        remember(gem);
        const Box counter=box(bux);
        const float x=info(0xa0);
        size(gem,width()-x,height()*.07f);
        screenTopLeft(gem,x,counter.t-height()*.01f);
    }
}
// Create and remove editor entities after the complete native App update.
void appUpdate(App* app) {
    n.appUpdate(app);
#ifdef __ANDROID__
    if ((!ready || !root()) && music_android::preview.world) music_android::clear();
#endif
    panelHandleOverlay=nullptr;
    if (!ready || !root()) return;
    // Native screen tweens can write the grab position after BaseApp's update.
    const bool webChat=enabled();
    if (menuChatSession && !menuPanelOpen()) {
        if (menuRespawnPending && panelChat.before>=0 && !panelChat.active)
            if (Entity* grab=find("ConsoleGrab")) {
                n.removeComponent(grab,kChatInterpolator);
                pos(grab,vec(grab,"pos2d").x,panelChat.before*height());
            }
        menuRespawnPending=false;
        menuChatSession=false;
    }
    restoreAfterTyping();
    const bool panelOpen=panelChat.dialog || menuChatSession;
    const bool panelBehavior=(panelOpen || panelChat.active) && panelChatEnabled();
    Entity* switchGrab=layoutSwitchGrab;
    layoutSwitchGrab=nullptr;
    const bool switchedLayout=switchGrab && menuChatSession && find("ConsoleGrab")==switchGrab;
    if (switchedLayout) {
        n.removeComponent(switchGrab,kChatInterpolator);
        animatedChatGrab=nullptr;
        if (webChat && panelBehavior) beginPanelChat(switchGrab,false);
        else finishPanelChat(false);
        if (webChat && panelChat.active) panelChat.height=layoutSwitchHeight/height();
        chatLayout(webChat,layoutSwitchHeight);
    } else if (webChat && panelOpen && !panelBehavior && panelChat.active) {
        finishPanelChat(false);
        n.hideMenus(false,true,false,false);
    } else if (!webChat || !panelOpen) {
        finishPanelChat(webChat && panelBehavior);
    } else if (panelBehavior && !panelChat.active) {
        beginPanelChat(find("ConsoleGrab"));
    }
    if (!panelOpen) panelChat.before=-1.f;

    // In web layout the connection and world-selection screens normally
    // enforce a fixed height. Let the native panel tween take precedence.
    if (panelOpen && !panelBehavior) nativePanelChat=webChat;
    else if (nativePanelChat) {
        Entity* grab=find("ConsoleGrab");
        if (!webChat || panelBehavior || !grab || !n.component(grab,kChatInterpolator,false)) {
            if (webChat && grab && !panelBehavior) {
                const float fraction=vec(grab,"pos2d").y/height();
                if (connecting) connectionHeight=fraction;
            }
            nativePanelChat=false;
        }
    }
    const bool worldSelection=chatScreen()==ChatScreen::WorldSelect;
    if (worldSelection)
        if (Entity* grab=find("ConsoleGrab")) {
            chatDrag={};
            hideWorldSelectHandle(grab);
            if (!panelOpen) {
                animatedChatGrab=nullptr;
                nativePanelChat=false;
                if (n.component(grab,kChatInterpolator,false)) n.removeComponent(grab,kChatInterpolator);
                if (!webChat) pos(grab,vec(grab,"pos2d").x,worldSelectLogHeight());
            }
        }
    if (webChat && (connecting || worldSelection || styledChatScreen==ChatScreen::WorldSelect ||
                    panelChat.active || animatedChatGrab || nativePanelChat)) {
        if (!switchedLayout) chatLayout(true);
        if (!worldSelection && (panelChat.active || (connecting && !nativePanelChat))) if (Entity* grab=find("ConsoleGrab")) {
            set(grab,"alpha",Variant(1.f));
            if (panelChat.active) panelHandleOverlay=n.component(grab,"OverlayRender",false);
        }
    }
    Entity* stockPause=!webChat && menuChatSession && panelBehavior ? stockPauseWithChat():nullptr;
    const bool webOptions=webChat && !panelBehavior && menuChatSession && !panelChat.dialog &&
        (find("OptionsMenu") || find("OptionsPage"));
    if (!worldSelection && (webOptions || (!webChat && panelBehavior && (panelChat.dialog || stockPause)))) if (Entity* grab=find("ConsoleGrab")) {
        if (shown(grab)) panelHandleOverlay=n.component(grab,"OverlayRender",false);
    }
    if (!stockPause) pauseChatFinger=-1;
    if (editor && editor->firstFrame) {
        editor->firstFrame=false;
        clearEditorStep();
    }
    if (editor && (!world() || menuOpen() || width()!=editor->W || height()!=editor->H)) {
        closeEditor(false,false);
    }
    if (closeRequested) closeEditor(closeRequested==1,true);
    if (openRequested) openEditor();
    // Track the avatar after the game update even when the Build finger
    // stays still and Android sends no move events for it.
    updateHeldBuildControls();
    updateWeather();
    updateWardrobe();
#ifdef __ANDROID__
    updateMusic();
    updateTiles();
#endif
    restoreRememberedPreviews();
}
void toggleSetting(VariantList* vl,const char* key) {
    if (!vl || vl->Get(1).GetType()!=Variant::TYPE_ENTITY) return;
    set(pref(key),Variant(vl->Get(1).GetEntity()->GetVar("checked")->GetUINT32()));
    n.save(real::GetApp());
}
void toggle(VariantList* vl) {
    if (!vl || vl->Get(1).GetType()!=Variant::TYPE_ENTITY) return;
    const bool checked=vl->Get(1).GetEntity()->GetVar("checked")->GetUINT32()==1;
    if (checked!=enabled() && menuChatSession && !panelChat.dialog &&
        (find("OptionsMenu") || find("OptionsPage"))) {
        if (Entity* grab=find("ConsoleGrab")) {
            layoutSwitchGrab=grab;
            layoutSwitchHeight=vec(grab,"pos2d").y;
        }
    }
    toggleSetting(vl,kEnabled);
}
void togglePanelChat(VariantList* vl) {
    toggleSetting(vl,kPanelChat);
    if (!panelChatEnabled()) {
        chatDrag={};
        pauseChatFinger=-1;
    }
}
void toggleHandles(VariantList* vl) { toggleSetting(vl,kHandles); }
void toggleChatOverlap(VariantList* vl) {
    toggleSetting(vl,kOverlapChat);
    if (world()) updateTouch();
}
void postInit() {
    ready=true;
    appSignal(kUpdateSignalOffset).connect(&update);
    for (unsigned signal:{kInputSignalOffset,kMoveSignalOffset}) {
        appSignal(signal).connect(&prioritizeInput,boost::signals2::at_front);
        appSignal(signal).connect(&clearPriorityInput,boost::signals2::at_back);
    }
    appSignal(kRenderSignalOffset).connect(&beginControlDraw,boost::signals2::at_front);
    appSignal(kRenderSignalOffset).connect(&endControlDraw,boost::signals2::at_back);
    if (pref("qolBrowserSplitPreferences")->GetUINT32()!=1) {
        set(pref(kHandles),Variant(uint32_t(enabled())));
        set(pref("qolBrowserSplitPreferences"),Variant(uint32_t(1)));
    }
    if (pref(kPanelChat)->GetType()==Variant::TYPE_UNUSED) set(pref(kPanelChat),Variant(uint32_t(0)));
    if (pref(kEnabled)->GetType()==Variant::TYPE_UNUSED) set(pref(kEnabled),Variant(uint32_t(0)));
}

void* resolve(const char* name) {
    std::string symbol(name);
    return game::GameHarness::get().resolveSymbol(symbol);
}
class BrowserUIPatch : public patch::BasePatch {
public:
    void apply() const override {
        auto& game=game::GameHarness::get();
#define LOAD(field, symbol) n.field = reinterpret_cast<decltype(n.field)>(resolve(symbol))
        LOAD(setVariant,"_ZN7Variant3SetERKS_");
        LOAD(fileManager,"_Z14GetFileManagerv");
        LOAD(readAsset,"_ZN11FileManager3GetESsPibb");
        LOAD(setPos,"_Z14SetPos2DEntityP6EntityRK7CL_Vec2IfE");
        LOAD(setSize,"_Z15SetSize2DEntityP6EntityRK7CL_Vec2IfE");
        LOAD(setScale,"_Z16SetScale2DEntityP6EntityRK7CL_Vec2IfE");
        LOAD(rect,"_Z23CreateOverlayRectEntityP6Entity7CL_Vec2IfES2_jN19RectRenderComponent12eVisualStyleE");
        LOAD(remove,"_ZN6Entity21RemoveEntityByAddressEPS_b");
        LOAD(setName,"_ZN6Entity7SetNameESs");
        LOAD(worldRenderer,"_Z16GetWorldRendererv");
        n.resetWeather=game::WeatherManager::resetWeather;
        n.weatherRevision=game::WeatherManager::weatherRevision;
        n.wardrobeAvatar=game::local_wardrobe::previewAvatar;
        n.wardrobeSelection=game::local_wardrobe::selection;
        n.restoreWardrobe=game::local_wardrobe::restoreSelection;
        n.wardrobeChoices=game::local_wardrobe::choices;
        n.wardrobeIcon=game::local_wardrobe::createIcon;
        n.wardrobeToggle=game::local_wardrobe::toggle;
        n.wardrobeSelected=game::local_wardrobe::selected;
        n.selectPunchEffect=game::local_wardrobe::selectEffect;
        n.selectedPunchEffect=game::local_wardrobe::selectedEffect;
        n.wardrobeReset=game::local_wardrobe::reset;
        n.weatherPreview=game::WeatherManager::previewWeather;
        LOAD(setText,"_Z13SetTextEntityP6EntityRKSs");
        LOAD(setItemFrame,"_ZN19ItemRenderComponent18SetupIconWithFrameEiNS_19ItemRenderFrameTypeE13eItemBoxColor");
        LOAD(nativeUI,"_Z18GetIsUsingNativeUIv");
        LOAD(morph,"_Z17MorphToVec2EntityP6EntityRKSs7CL_Vec2IfEj16eInterpolateTypei");
        LOAD(morphFloat,"_Z18MorphToFloatEntityP6EntitySsfj16eInterpolateTypei");
        LOAD(removeComponent,"_ZN6Entity21RemoveComponentByNameERKSs");
        LOAD(arcadeStart,"_ZN27TouchHandlerArcadeComponent16HandleClickStartER7CL_Vec2IfEj");
        LOAD(arcadeMove,"_ZN27TouchHandlerArcadeComponent15HandleClickMoveER7CL_Vec2IfEj");
        LOAD(arcadeEnd,"_ZN27TouchHandlerArcadeComponent14HandleClickEndER7CL_Vec2IfEj");
        LOAD(getTouch,"_ZN7BaseApp8GetTouchEi");
        LOAD(claim,"_ZN14TouchTrackInfo13SetWasHandledEbP6Entity");
        LOAD(message,"_ZN7Message17GetGUIMessageTypeEPK11VariantList");
        LOAD(save,"_ZN3App4SaveEv");
        LOAD(inventory,"g_inventoryInfo");
        LOAD(large,"_Z13IsLargeScreenv");
        LOAD(reloadOverlay,"_ZN22OverlayRenderComponent17OnFileNameChangedEP7Variant");
        LOAD(setSurface,"_ZN22OverlayRenderComponent10SetSurfaceEP11SurfaceAnimb");
        LOAD(resources,"_Z18GetResourceManagerv");
        LOAD(surface,"_ZN15ResourceManager14GetSurfaceAnimERKSsb");
        LOAD(createCheckBox,"_Z14CreateCheckboxP6EntitySsSsffb5eFontfbSsbSs");
        LOAD(showLogGrabber,"_Z14ShowLogGrabberv");
        LOAD(defaultLogGeometry,"_ZN3App31InitLog_CalculateLogOverlaySizeER7CL_Vec2IfES2_");
        LOAD(checkBox,"_Z18SetCheckBoxCheckedP6Entitybb");
        LOAD(enforceFont,"_Z35EnforceMinimumFontLineToScreenRatio5eFontff");
        LOAD(entity,"_ZN6Entity15GetEntityByNameERKSs");
        LOAD(component,"_ZN6Entity18GetComponentByNameERKSsb");
        LOAD(getInventory,"_Z21GetInventoryComponentv");
        LOAD(localPlayer,"_ZN18GameLogicComponent14GetLocalPlayerEv");
        LOAD(lastLogY,"gLastLogRectY");
#undef LOAD
        void* activateTextInputTarget=resolve("_Z23ActivateTextInputEntityP6Entity");
        void* createChatInputTarget=resolve("_Z18CreateInputChatBarb");
        void* killChatInputTarget=resolve("_Z16KillInputChatBarb");
        void* sendPacketTarget=resolve("_Z10SendPacket15eNetMessageTypeRKSsP9_ENetPeer");
        void* pauseMenuTarget=resolve("_Z15PauseMenuCreateP6Entity");
        void* optionsMenuTarget=resolve("_Z17OptionsMenuCreateP6Entityb");
        void* hideMenusTarget=resolve("_Z9HideMenusbbbb");
        void* showMenusTarget=resolve("_Z9ShowMenusbbbb");
        void* avatarIconTarget=resolve("_ZN9NetAvatar24SetAndBroadcastIconStateE10eIconState");
        void* dialogIsOpenTarget=resolve("_ZN18GameLogicComponent14DialogIsOpenedEv");
        void* levelTouchTarget=resolve("_ZN19LevelTouchComponent29HandleTouchAtWorldCoordinatesE7CL_Vec2IfEb");
        void* dialogSelectTarget=resolve("_Z25GenericDialogMenuOnSelectP11VariantList");
        void* killDialogTarget=resolve("_Z21KillGenericDialogMenuP6Entitybb");
        void* dialogTarget=resolve("_Z23GenericDialogMenuCreateP6EntityRKSs");
        void* connectionTarget=resolve("_Z14InitConnectionv");
        void* worldSelectTarget=resolve("_Z21WorldSelectMenuCreateP6EntityPKcb");
        void* mainMenuTarget=resolve("_Z14CreateMainMenuP11VariantList");
        void* touchTarget=resolve("_Z27UpdateTouchControlPositionsv");
        void* endTarget=resolve("_Z16OnConsoleGrabEndP11VariantList");
        void* backTarget=resolve("_Z28OnPressingBackDuringGameplayP11VariantList");
        void* changedTarget=resolve("_Z19OnLogGrabBarChangedP7Variant");
        void* resizeTarget=resolve("_Z27OnArcadeInput_ResizeControl12eVirtualKeysbRKSs");
        void* arcadeTarget=resolve("_ZN27TouchHandlerArcadeComponent7OnInputEP11VariantList");
        void* drawTarget=resolve("_ZN22OverlayRenderComponent8OnRenderEP11VariantList");
        void* appUpdateTarget=resolve("_ZN3App6UpdateEv");
        void* fontTarget=resolve("_Z15GetLogTextScalev");
        game.hookFunction(activateTextInputTarget,&activateTextInput,&n.activateChatInput);
        game.hookFunction(createChatInputTarget,&createChatInput,&n.createChatInput);
        game.hookFunction(killChatInputTarget,&killChatInput,&n.killChatInput);
        game.hookFunction(sendPacketTarget,&sendPacket,&n.sendPacket);
        game.hookFunction(pauseMenuTarget,&pauseMenu,&n.pauseMenu);
        game.hookFunction(optionsMenuTarget,&optionsMenu,&n.optionsMenu);
        game.hookFunction(hideMenusTarget,&hideMenus,&n.hideMenus);
        game.hookFunction(showMenusTarget,&showMenus,&n.showMenus);
        game.hookFunction(avatarIconTarget,&broadcastAvatarIcon,&n.avatarIcon);
        game.hookFunction(dialogIsOpenTarget,&dialogIsOpen,&n.dialogIsOpen);
        game.hookFunction(levelTouchTarget,&levelTouch,&n.levelTouch);
        if (void* target=resolve("_ZN19LevelTouchComponent5OnAddEP6Entity"))
            game.hookFunction(target,&levelTouchAdded,&n.levelTouchAdded);
        if (void* target=resolve("_ZN19LevelTouchComponent8OnRemoveEv"))
            game.hookFunction(target,&levelTouchRemoved,&n.levelTouchRemoved);
        game.hookFunction(dialogSelectTarget,&selectDialogButton,&n.dialogSelect);
        game.hookFunction(killDialogTarget,&killDialog,&n.killDialog);
        game.hookFunction(dialogTarget,&dialogMenu,&n.dialogMenu);
        game.hookFunction(connectionTarget,&initConnection,&n.initConnection);
        game.hookFunction(worldSelectTarget,&worldSelect,&n.worldSelect);
        game.hookFunction(mainMenuTarget,&mainMenu,&n.mainMenu);
        game.hookFunction(touchTarget,&updateTouch,&n.updateTouch);
        game.hookFunction(endTarget,&grabEnd,&n.grabEnd);
        game.hookFunction(backTarget,&back,&n.back);
        game.hookFunction(changedTarget,&logChanged,&n.logChanged);
        game.hookFunction(fontTarget,&logScale,&n.logScale);
        game.hookFunction(resizeTarget,&resizeControl,&n.resizeControl);
        game.hookFunction(arcadeTarget,&arcadeInput,&n.arcadeInput);
        game.hookFunction(drawTarget,&drawOverlay,&n.drawOverlay);
        game.hookFunction(appUpdateTarget,&appUpdate,&n.appUpdate);
        game::OptionsManager::get().addCheckboxOption("qol","UI",kEnabled,"Web chat size and position",&toggle);
        game::OptionsManager::get().addCheckboxOption("qol","UI",kHandles,"Web handles for chat and backpack",&toggleHandles);
        game::OptionsManager::get().addCheckboxOption("qol","UI",kPanelChat,"Interactive chat in menus and dialogs",&togglePanelChat);
        game::OptionsManager::get().addCheckboxOption("qol","UI",kOverlapChat,"Allow controls to overlap chat",&toggleChatOverlap);
        game::EventsAPI::get().m_sig_postInit.connect(&postInit);
    }
};
::patch::internal::RegisterPatch<BrowserUIPatch, ::patch::PatchType::User> registerBrowserUI("browser_chat_controls");
} // namespace

float previewCameraShift(float avatarScreenX,float viewWidth) {
    if (!ready || (!localPreviewDialog && previewCamera.weight==0.f)) return 0.f;
    const bool pendingPage=wardrobeRequest.id==kShowWardrobePage;
    const bool wardrobeOpen=wardrobeDialog &&
        (pendingPage || (localPreviewDialog && localPreviewDialog->GetName()=="GenericDialog"));
    const auto* logic=real::GetApp()->GetGameLogic();
    const void* currentWorld=logic && logic->m_pWorld && n.wardrobeAvatar() ? logic->m_pWorld : nullptr;
    if (!currentWorld) {
        previewCamera={};
        return 0.f;
    }
    return previewCamera.shift(currentWorld,wardrobeOpen && currentWorld==wardrobeDialogWorld,
                               avatarScreenX,viewWidth,std::chrono::steady_clock::now());
}

float beginHUD() {
    if (!ready || !n.inventory) return -1;
    float activeWidth=info(0xa0);
    if (chatStyled) info(0xa0)=stockLogWidth;
    return activeWidth;
}
void endHUD(float activeWidth) {
    if (activeWidth<0) return;
    info(0xa0)=activeWidth;
    chatDirty=true;
}
void addOptions(Entity* content,float x,float& y,unsigned font,float fs) {
    if (!ready) return;
#ifdef __ANDROID__
    if (!world() && !connecting && !find("WorldSelectMenu") && !find("InitConnection")) {
        y+=real::iPadMapY(12);
        Entity* import=button(content,"qol_music_import","Import music (.GMSF or .ZIP)",x,y,font,fs,0xccb887ffu);
        if(import) {
            import->GetFunction("OnButtonSelected")->sig_function.connect([](VariantList*) {
                if(world()||connecting||find("WorldSelectMenu")||find("InitConnection"))return;
                if(!music_android::openPicker()) real::LogToConsole("%s",music_android::status.c_str());
            });
            y+=vec(import,"size2d").y+real::iPadMapY(12);
        }
    }
#endif
    const std::string lastWeatherStep=weatherStatus();
    if (!lastWeatherStep.empty()) {
        y += real::iPadMapY(12);
        if (Entity* label=real::CreateTextLabelEntity(content,"qol_weather_status",x,y,"Weather: "+lastWeatherStep)) {
            real::SetupTextEntity(label,font,fs);
            y += vec(label,"size2d").y+real::iPadMapY(10);
        }
    }
    if (!world()) return;
    y += real::iPadMapY(12);
    Entity* label=real::CreateTextLabelEntity(content,"ctrl_head",x,y,"Controls (dev):");
    real::SetupTextEntity(label,font,fs);
    y += vec(label,"size2d").y + real::iPadMapY(8);
    Entity* edit=button(content,"ctrl_edit","Edit controls",x,y,font,fs,0xccb887ffu);
    edit->GetFunction("OnButtonSelected")->sig_function.connect([](VariantList*) {
        if (editor || openRequested) return;
        markEditorStep(EditorStep::Requested);
        openRequested=true;
    });
    float rx=x+vec(edit,"size2d").x+real::iPadMapX(24);
    Entity* reset=button(content,"ctrl_reset","Reset",rx,y,font,fs,0xccb887ffu);
    reset->GetFunction("OnButtonSelected")->sig_function.connect([](VariantList*) { saveTuning(ControlTuning()); updateTouch(); });
    y += std::max(vec(edit,"size2d").y,vec(reset,"size2d").y)+real::iPadMapY(20);
    if (const char* step=interruptedEditorStep()) {
        const std::string report=std::string("Edit controls stopped while ")+step+".";
        if (Entity* status=real::CreateTextLabelEntity(content,"ctrl_status",x,y,report)) {
            real::SetupTextEntity(status,font,fs);
            y += vec(status,"size2d").y+real::iPadMapY(10);
        }
    }
}
} // namespace browser_ui
