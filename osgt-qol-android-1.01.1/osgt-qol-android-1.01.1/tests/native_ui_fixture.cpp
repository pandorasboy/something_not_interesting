// Runs the actual adapter against an in-memory native entity/signal boundary.
// This exercises ownership and transitions; it is not an Android renderer test.
#include "../src/patch/user/browser_ui.cpp"
#include <cassert>
#include <iostream>
#include <cstdlib>
#include <unistd.h>
using namespace browser_ui;
namespace game { namespace local_wardrobe {
std::vector<Choice> choices() {
 std::vector<Choice> items={{80,0,"Starter hat"},{100,5,"Legendary Dragon"},{200,6,"Phoenix Wings"},{290,4,"Focused Eyes"},{3774,4,"No-Face"}};
 for (int i=0;i<27;++i) items.push_back({300+i,6,"Back "+std::to_string(i)});
 return items;
}
void* previewAvatar() {return nullptr;}
Selection selection() {return {};}
void restoreSelection(const Selection&) {}
Entity* createIcon(Entity*,int) {return nullptr;}
bool toggle(int) {return false;}
bool selected(int) {return false;}
void reset() {}
bool selectEffect(int) {return false;}
int selectedEffect() {return -1;}
}}

namespace {
App app;
float W=1920,H=1080, inventoryY=900;
unsigned char inventory[376]{};
alignas(void*) unsigned char inventoryComponent[280]{};
float lastLogY=0,lastChatScale=0;
struct Touch {
 bool handled=false;
 std::array<unsigned char,31> nativePrefix{};
 Entity* owner=nullptr;
} touches[11];
static_assert(offsetof(Touch,owner)==0x20,"must match 4.03 touch owner field");
bool nativeControlsDisabled=false;
int nativeControlEvents=0, showGrabCalls=0, textSetups=0, surfaceLookups=0;
int nativeChatHides=0, nativeChatShows=0, chatActivations=0;
int wardrobeChoice=0, wardrobeResets=0, weatherActivations=0;
unsigned stockBackgroundRevision=1, restoredOutfits=0, appliedWeatherCount=0;
void* stockLocalAvatar=reinterpret_cast<void*>(1);
int punchEffect=-1;
bool nativeKeyboard=false;
game::local_wardrobe::Selection wardrobeFixtureSlots{};
int fixtureImportedClothing=0;
int weatherRenderer=0, weatherResets=0, previewWeatherId=-1, avatarIconUpdates=0;
bool weatherApplySucceeds=true, weatherDialogCancelled=false;
std::string previewWeatherParameter;
std::string sentPacket;
int sentType=0;
void* sentPeer=nullptr;
CL_Vec2f morphStart,morphEnd;
unsigned pickerOpens=0,pickerCloses=0;
void advanceChatTween(float progress) {
 auto* grab=find("ConsoleGrab");
 assert(n.component(grab,kChatInterpolator,false));
 pos(grab,morphStart.x+(morphEnd.x-morphStart.x)*progress,
          morphStart.y+(morphEnd.y-morphStart.y)*progress);
 if(progress>=1) n.removeComponent(grab,kChatInterpolator);
}
std::vector<EntityComponent*> renderOrder;
int horizontalSurface, stockSurface;
std::string savePath;
void* drawnSurface=nullptr;
bool failNextRect=false;
int saves=0,updates=0,geometryNotifications=0,reloads=0,legacyLogCalls=0;
void assign(Variant* v,const Variant& x){v->copy(x);v->changed(v);++geometryNotifications;}
void geometry(Entity* e,const char* key,const CL_Vec2f& x){assign(e->GetVar(key),Variant(x));
 if(std::string(key)=="scale2d" && e->GetComponentByName("OverlayRender"))geometry(e,"size2d",{e->art.x*x.x,e->art.y*x.y});
 // Simulate the native alignment-aware click rectangle, notified by native setters.
 auto p=e->GetVar("pos2d")->GetVector2(),s=e->GetVar("size2d")->GetVector2();
 auto a=anchor(e->GetVar("alignment")->GetUINT32(),s.x,s.y);
 e->hit=Rectf(p.x-a.x,p.y-a.y,p.x-a.x+s.x,p.y-a.y+s.y);
}
Entity* add(Entity* parent,const std::string& name,float x,float y,float w,float h,unsigned alignment=0){
 auto* e=parent->add(new Entity(name));e->art={w,h};e->GetVar("alignment")->Set(alignment);
 geometry(e,"size2d",{w,h});geometry(e,"pos2d",{x,y});return e;
}
Entity* overlay(Entity* p,const CL_Vec2f& pos,const CL_Vec2f& size,uint32_t color,int){
 if(failNextRect){failNextRect=false;return nullptr;}
 auto* rect=add(p,"rect",pos.x,pos.y,size.x,size.y);
 rect->GetVar("color")->Set(color);
 rect->components["RectRender"];
 return rect;
}
Entity* label(Entity* p,const std::string& name,float x,float y,const std::string& text){
 auto* entity=add(p,name,x,y,text.size()*8.f,24);
 *entity->GetVar("text")=Variant(text);
 return entity;
}
Entity* textButton(Entity* p,const std::string& name,float x,float y,const std::string& text,bool,int,const std::string&,bool,const std::string&,bool,bool){
 return label(p,name,x,y,text);
}
void setScaleBySize(Entity* e,const CL_Vec2f& target,bool,bool){
 float ratio=std::min(target.x/e->art.x,target.y/e->art.y);
 geometry(e,"scale2d",{ratio,ratio});geometry(e,"size2d",{e->art.x*ratio,e->art.y*ratio});
}
bool remove(Entity* p,Entity* e,bool destroy){auto i=std::find(p->children.begin(),p->children.end(),e);if(i==p->children.end())return false;p->children.erase(i);if(destroy)delete e;return true;}
void nativeUpdate(){
 ++updates;
 // Model only the original native contract: absolute Y writes; preserve x/size.
 for(const char* key:kControls)if(auto* e=find(key)){
  auto p=vec(e,"pos2d");pos(e,p.x,inventoryY-info(0x44)-(key==kControls[0]||key==kControls[1]?0:20));
 }
}
Entity* findLive(Entity* e,const std::string& key){
 if(e->tagged)return nullptr;if(e->GetName()==key)return e;
 for(auto* c:e->children)if(auto* out=findLive(c,key))return out;
 return nullptr;
}
void handleArt(Entity* e){
 e->art={128,64};geometry(e,"scale2d",{120.f/128,90.f/64});
 auto* v=&e->components["OverlayRender"].vars["fileName"];
 v->copy(Variant(std::string("interface/handle_big.rttex")));
 v->changed.connect([e](Variant* v){e->art=v->GetString()=="interface/handle_horizontal.rttex"?CL_Vec2f(88,25):CL_Vec2f(128,64);auto s=vec(e,"scale2d");geometry(e,"size2d",{e->art.x*s.x,e->art.y*s.y});});
}
void bind(){
 real::GetApp=+[](){return &app;};real::GetScreenSizeXf=+[](){return W;};real::GetScreenSizeYf=+[](){return H;};
 real::iPadMapX=+[](float x){return x*W/1024;};real::iPadMapY=+[](float y){return y*H/768;};
 real::CreateOverlayEntity=+[](Entity* p,const std::string& name,const std::string& art,float x,float y){
  Entity* e=add(p,name,x,y,128,80);
  e->components["OverlayRender"].GetVar("fileName")->copy(Variant(art));
  return e;
 };
 real::CreateTextLabelEntity=&label;real::CreateTextButtonEntity=&textButton;
 real::SetupTextEntity=+[](Entity* e,uint32_t font,float fs){
  if(e->GetName()=="ConsoleLog"){lastChatScale=fs;++textSetups;}
  if(e->GetParent() && (e->GetParent()->GetName()=="QolPickerPanel" ||
                        e->GetParent()->GetName()=="QolEffectCell")) {
   if(auto* text=e->GetVarIfExists("text")){
    assert(font==1);
    const std::string label=text->GetString();
    unsigned chars=0;
    for(size_t i=0;i<label.size();++i){
     if(label[i]=='`' && i+1<label.size()) ++i;
     else ++chars;
    }
    size(e,chars*8.f*fs,24.f*fs);
    e->GetVar("fixtureFontScale")->Set(fs);
   }
  }
  return e;
 };
 real::AddBMPRectAroundEntity=+[](Entity* button,uint32_t color,uint32_t border,float,bool raised,float,uint32_t,bool){
  if(button->GetParent()->GetName()!="QolPickerPanel" &&
     button->GetParent()->GetName()!="QolEffectCell")return;
  assert(raised && color==kDialogButtonColor && border==kDialogButtonColor);
  auto* rect=overlay(button->GetParent(),vec(button,"pos2d"),vec(button,"size2d"),color,0);
  rect->SetName("BGRect"+button->GetName());
 };
 real::EntitySetScaleBySize=&setScaleBySize;
 real::GetFontAndScaleToFitThisLinesPerScreenY=+[](uint32_t& font,float& fs,float){font=1;fs=1;};
 real::DisableAllButtonsEntity=+[](Entity* e,bool disabled){e->GetVar("disabled")->Set(uint32_t(disabled));};
 real::ResizeScrollBounds=+[](VariantList* args){assert(args->Get(0).GetEntity());};
 real::SlideScreen=+[](Entity* e,bool,int,int){return e;};
 real::MessageManagerCallEntityFunction=+[](void*,Entity* e,int,const std::string&,VariantList*,int){if(e->GetParent())remove(e->GetParent(),e,true);};
 real::GetMessageManager=+[]()->void*{return nullptr;};
 real::OptionsMenuCreate=+[](Entity* p,bool fromMain){optionsMenu(p,fromMain);};
 n.pauseMenu=+[](Entity* p){return add(p,"PauseMenu",0,0,W,H);};
 n.optionsMenu=+[](Entity* p,bool){assert(!find("OptionsMenu"));return add(p,"OptionsMenu",0,0,W,H);};
 n.setVariant=&assign;n.setPos=+[](Entity* e,const CL_Vec2f& p){geometry(e,"pos2d",p);};
 n.setSize=+[](Entity* e,const CL_Vec2f& s){geometry(e,"size2d",s);};n.setScale=+[](Entity* e,const CL_Vec2f& s){geometry(e,"scale2d",s);};
 n.reloadOverlay=+[](EntityComponent*,Variant*){++reloads;};
 n.drawOverlay=+[](EntityComponent* component,VariantList*){drawnSurface=component->surface;renderOrder.push_back(component);};
 n.arcadeInput=+[](EntityComponent*,VariantList*){assert(false && "Duplicate native control dispatch");};
 n.dialogIsOpen=+[](GameLogicComponent*){return find("GenericDialog")!=nullptr;};
 n.arcadeStart=+[](EntityComponent* component,CL_Vec2f& point,unsigned finger){
  assert(!dialogIsOpen(nullptr));
  const auto& r=component->arcadeRect;
  assert(contains({r[0],r[1],r[2],r[3]},point));
  assert(component->activeFinger==-1);
  // Some native arcade controls do not claim in HandleClickStart. The
  // adapter must still keep the chat from taking the visible button's tap.
  component->activeFinger=finger;
  ++nativeControlEvents;
 };
 n.arcadeMove=+[](EntityComponent* component,CL_Vec2f&,unsigned finger){
  assert(component->activeFinger==int(finger));
  ++nativeControlEvents;
 };
 n.arcadeEnd=+[](EntityComponent* component,CL_Vec2f&,unsigned finger){
  assert(component->activeFinger==int(finger));
  component->activeFinger=-1;
  ++nativeControlEvents;
 };
 n.setSurface=+[](EntityComponent* component,void* surface,bool){component->surface=surface;};
 n.resources=+[]()->void*{return &horizontalSurface;};
 n.surface=+[](void* manager,const std::string& art,bool based)->void*{
  assert(based && art==kHorizontal);
  ++surfaceLookups;
  return manager;
 };
 real::GetSavePath=+[](){return savePath;};
 n.appUpdate=+[](App* app){
  assert(!openRequested || !editor);
  app->m_sig_update(nullptr);
  assert(!openRequested || !editor); // BaseApp dispatch must leave creation queued
 };
 n.createCheckBox=+[](Entity* p,const std::string& name,const std::string& text,float x,float y,
                        bool checked,uint32_t,float,bool blocked,const std::string&,bool,const std::string&){
  (void)blocked;
  Entity* e=add(p,name,x,y,22,22);
  e->GetVar("checked")->Set(uint32_t(checked));
  label(e,"_text"+name,24,0,text);
  return e;
 };
 n.checkBox=+[](Entity* e,bool checked,bool animate){assert(!animate);e->GetVar("checked")->Set(uint32_t(checked));};
 n.resizeControl=+[](uint32_t key,bool down,const std::string&){
  int i=key==0x7a126?0:key==0x7a127?1:(key==0x7a124 || key==0x7a158)?2:3;
  Entity* e=find(kControls[i]);
  const Geometry& g=originals.at(e);
  const float f=down?1.15f:1.f;
  scale(e,{g.scale.x*f,g.scale.y*f});
  size(e,g.s.x*f,g.s.y*f);
 };
 n.setName=+[](Entity* entity,const std::string& name){assert(!name.empty());entity->SetName(name);};
 n.rect=&overlay;n.remove=&remove;n.inventory=inventory;n.updateTouch=&nativeUpdate;
 n.initConnection=+[](){return find("InitConnection");};
 n.worldSelect=+[](Entity*,const char*,bool){return find("WorldSelectMenu");};
 n.mainMenu=+[](VariantList*){};
 n.morph=+[](Entity* grab,const std::string& variable,const CL_Vec2f& target,unsigned duration,int method,int delay){
  if(grab->GetName()=="QolPickerPanel"){
   assert(variable=="pos2d" && method==1 && delay==0);
   if(duration==350){assert(vec(grab,"pos2d").y<0 && target.y==0);++pickerOpens;}
   else {assert(duration==450 && target.y<0);++pickerCloses;}
   pos(grab,target.x,target.y);
   return;
  }
  assert(variable==kChatPosition && duration==500 && method==1 && delay==0);
  morphStart=vec(grab,"pos2d");morphEnd=target;
  grab->components[kChatInterpolator];
 };
 n.morphFloat=+[](Entity* entity,const std::string& variable,float target,unsigned duration,int method,int delay){
  assert(variable=="alpha" && method==1 && delay==0);
  if(duration==350)assert(entity->GetVar("alpha")->GetFloat()==0.f && target>0.f);
  else assert(duration==450 && target==0.f);
  set(entity,"alpha",Variant(target));
 };
 n.removeComponent=+[](Entity* grab,const std::string& name){return grab->components.erase(name)!=0;};
 n.hideMenus=+[](bool skipLog,bool,bool,bool disableControls){
  nativeControlsDisabled=disableControls;
  if(!skipLog){++nativeChatHides;n.morph(find("ConsoleGrab"),kChatPosition,{W*.5f,0},500,1,0);}
 };
 n.showMenus=+[](bool skipLog,bool,bool,bool){
  if(!skipLog){++nativeChatShows;n.morph(find("ConsoleGrab"),kChatPosition,{W*.5f,info(0x7c)},500,1,0);}
 };
 n.dialogMenu=+[](Entity* parent,const std::string& text){
  hideMenus(false,false,false,true);
  auto* dialog=add(parent,"GenericDialog",0,0,W,H);
  dialog->components["RectRender"];
  if (text.find("qol_local_weather")!=std::string::npos || text.find("qol_local_items")!=std::string::npos ||
      text.find("qol_local_effects")!=std::string::npos) {
   auto* viewport=add(dialog,"scroll",0,0,18,8);
   viewport->components["Scroll"];
   auto* scroll=add(viewport,"scroll_child",0,0,300,300);
   for (const auto& weather:game::local_weather::kChoices)
    if (const char* field=weatherField(weather.id)) {
     if (text.find(std::string("add_text_input|")+field+"|")==std::string::npos) continue;
     auto* input=add(scroll,std::string("input_string|")+field,0,0,180,30);
     *input->components["InputTextRender"].GetVar("text")=Variant(std::string("initial"));
     activateTextInput(input);
    }
   size_t start=0;
   while ((start=text.find("add_button|",start))!=std::string::npos) {
    start+=11;
    const size_t end=text.find('|',start);
    const size_t labelEnd=text.find('|',end+1);
    auto* row=add(scroll,"_button_"+text.substr(start,end-start),0,0,180,30);
    *row->GetVar("text")=Variant(text.substr(end+1,labelEnd-end-1));
    start=labelEnd;
   }
   if (text.find("|Close||")!=std::string::npos) add(scroll,"button_cancel",0,0,180,30);
   broadcastAvatarIcon(nullptr,2);
  }
  return dialog;
 };
 n.wardrobeChoices=game::local_wardrobe::choices;
 n.wardrobeIcon=+[](Entity* p,int){
  Entity* icon=add(p,"WardrobeIcon",0,0,32,32);
  icon->components["ItemRender"];
  return icon;
 };
 n.setItemFrame=+[](EntityComponent* render,int,int frame,int color){
  assert(frame==1);
  render->GetVar("fixtureItemBox")->Set(uint32_t(color));
 };
 n.wardrobeAvatar=+[](){return stockLocalAvatar;};
 n.wardrobeSelection=+[](){return wardrobeFixtureSlots;};
 n.restoreWardrobe=+[](const game::local_wardrobe::Selection& items){wardrobeFixtureSlots=items;++restoredOutfits;};
 n.wardrobeToggle=+[](int id){
  wardrobeChoice=id;
  auto& slot=wardrobeFixtureSlots[id==100?5:id==3774?4:6];
  slot=slot==id?0:id;
  return true;
 };
 n.importedClothingCarrier=+[](int id){return id==16468 ? 46 : id==16576 ? 350 : id==5078 ? 92 : 0;};
 n.importedClothingSelected=+[](int id){return fixtureImportedClothing==id;};
 n.importedClothingIcon=n.wardrobeIcon;
 n.toggleImportedClothing=+[](int id){fixtureImportedClothing=fixtureImportedClothing==id ? 0 : id;return true;};
 n.wardrobeSelected=+[](int id){
  if (id==3774) return wardrobeFixtureSlots[4]==id;
  return wardrobeFixtureSlots[5]==id || wardrobeFixtureSlots[6]==id;
 };
 n.selectPunchEffect=+[](int mode){punchEffect=mode;return true;};
 n.selectedPunchEffect=+[](){return punchEffect;};
 n.wardrobeReset=+[](){++wardrobeResets;wardrobeChoice=0;wardrobeFixtureSlots={};};
 n.setText=+[](Entity* entity,const std::string& text){*entity->GetVar("text")=Variant(text);};
 n.nativeUI=+[](){return nativeKeyboard;};
 n.worldRenderer=+[]()->void*{return &weatherRenderer;};
 n.weatherRevision=+[](void*,const void*){return stockBackgroundRevision;};
 n.importedWeatherAvailable=+[](int id){return id==game::local_weather::kParadiseCity;};
 n.resetWeather=+[](void* renderer){
  assert(renderer==&weatherRenderer);
  ++weatherResets;
  if (previewWeatherId<0) return false;
  previewWeatherId=-1;
  return true;
 };
 n.weatherPreview=+[](void* renderer,int id,const std::string& parameter)->const char*{
  assert(renderer==&weatherRenderer);
  if (!weatherApplySucceeds) return "native preview unavailable";
  ++appliedWeatherCount;
  previewWeatherId=id;
  previewWeatherParameter=parameter;
  return nullptr;
 };
 n.dialogSelect=+[](VariantList*){assert(false && "local dialog must stay local");};
 n.avatarIcon=+[](void*,int){++avatarIconUpdates;};
 n.createChatInput=+[](bool keyboardAlreadyOpen){
  auto* grab=find("ConsoleGrab");
  auto* bar=add(find("ConsoleLogParent"),"ConsoleInputBG",0,0,info(0xa0),50);
  add(bar,"ConsoleInputBox",0,0,400,25);
  const CL_Vec2f before=vec(grab,"pos2d");
  pos(grab,before.x,keyboardAlreadyOpen ? 60.f : std::max(50.f,before.y));
  logChanged(nullptr);
  return bar;
 };
 n.killChatInput=+[](bool collapseLog){
  auto* bar=find("ConsoleInputBG");
  if(!bar)return;
  bar->SetName("ConsoleInputBGDelete");
  auto* grab=find("ConsoleGrab");
  if(collapseLog) pos(grab,vec(grab,"pos2d").x,0);
  logChanged(nullptr);
  remove(bar->GetParent(),bar,true);
 };
 n.activateChatInput=+[](Entity* input){
  if (input==find("ConsoleInputBox")) ++chatActivations;
  else {
   assert(input && input->GetName().find("input_string|qol_")==0);
   ++weatherActivations;
  }
 };
 n.sendPacket=+[](int type,const std::string& message,void* peer){
  sentType=type;sentPacket=message;sentPeer=peer;
 };
 n.killDialog=+[](Entity* dialog,bool cancel,bool send){
  if (dialog->GetName()=="scroll_child") {
   assert(!send);
   weatherDialogCancelled=cancel;
   broadcastAvatarIcon(nullptr,0);
   do { dialog=dialog->GetParent(); } while (dialog && dialog->GetName()!="GenericDialog");
   assert(dialog);
  }
  dialog->SetName("GenericDialogClosing");
  showMenus(false,false,false,false);
  // Native world-selection close may queue another morph after ShowMenus.
  n.morph(find("ConsoleGrab"),kChatPosition,{W*.5f,H*.2f},500,1,0);
 };
 n.showLogGrabber=+[](){
  ++showGrabCalls;
  Entity* grab=find("ConsoleGrab");
  set(grab,"alpha",Variant(1.f));
  set(grab,"disabled",Variant(uint32_t(0)));
 };
 n.defaultLogGeometry=+[](App*,CL_Vec2f& pos,CL_Vec2f& size){
  pos={0,0}; size={W*.86f,H*350.f/768.f};
 };
 n.getTouch=+[](BaseApp*,int i)->void*{return &touches[i];};n.claim=+[](void* t,bool handled,Entity* owner){static_cast<Touch*>(t)->handled=handled;static_cast<Touch*>(t)->owner=owner;};
 n.message=+[](const VariantList* vl){return int(vl->v[0].u);};n.save=+[](App*){++saves;};
 n.entity=&findLive;
 n.component=+[](Entity* e,const std::string& name,bool){return e->GetComponentByName(name);};
 n.getInventory=+[]()->void*{return inventoryComponent;};n.lastLogY=&lastLogY;
 n.large=+[](){return W>480 || H>480;};
 n.enforceFont=+[](uint32_t,float scale,float){return scale;};n.logScale=+[](){return 1.6f;};
 n.grabEnd=+[](VariantList*){};n.logChanged=+[](Variant*){++legacyLogCalls;};n.back=+[](VariantList*){};
}
void tick(){appUpdate(&app);}
void makeWorld(){
 app.m_pEntityRoot=new Entity("root");auto* gui=add(app.m_pEntityRoot,"GUI",0,0,W,H);
 auto* menu=add(gui,"GameMenu",0,0,W,H);auto* bg=add(menu,"TouchControlsBG",0,0,W,H);
 add(bg,"TouchLeft",50,810,170,120);add(bg,"TouchRight",480,810,170,120,3);
 add(bg,"JumpButton",1550,790,125,125,1);add(bg,"PunchButton",1770,790,125,125,1);
 add(gui,"ItemsParent",0,inventoryY,W,180);auto* items=find("ItemsParent");
 auto* ig=add(items,"InventoryGrab",W*.5f,0,120,90,2);handleArt(ig);
 *reinterpret_cast<Entity**>(inventoryComponent+0x110)=ig;
 add(gui,"ToolSelectMenu",500,980,750,100);
 auto* logp=add(gui,"ConsoleLogParent",0,0,W,H);add(logp,"LogRectBG",50,0,W*.8f,H*.2f);
 auto* log=add(logp,"ConsoleLog",60,10,W*.8f-28,H*.2f-20);
 auto* scroll=add(log,"LogScroller",0,0,W*.8f,H*.2f);auto* child=add(scroll,"scroll_child",0,0,W*.8f,H*.2f);add(child,"LogDisplayEntity",0,0,W*.8f,H*.2f);
 auto* cg=add(logp,"ConsoleGrab",W*.5f,H*.2f,120,90,5);handleArt(cg);
 cg->GetVar("pos2d")->changed.connect(&logChanged);
 add(menu,"MENU",W*.82f,10,120,60,1);add(menu,"CHAT",W*.82f,100,120,120,1);add(menu,"FRIENDS",W*.82f,240,120,120,1);
 add(menu,"BuxEnt",W*.95f,390,100,40);add(menu,"GemTouch",W*.82f,390,120,40);
 info(0xa0)=W*.8f;info(0x44)=90;info(0x7c)=H*.2f;info(0x9c)=H*.16f;
}
void send(int kind,float x,float y,int finger=0){
 if (!kind) touches[finger]={};
 VariantList v;v.Get(0).Set(uint32_t(kind));v.Get(1).Set(CL_Vec2f(x,y));v.Get(2).Set(uint32_t(finger));if(kind==2)app.m_sig_input_move(&v);else app.m_sig_input(&v);if(kind==1) touches[finger]={};}
void checkHitboxes(){for(const char* name:kControls){Entity* e=find(name);Box b=box(e);assert(std::abs(b.l-e->hit.left)<.001f);assert(std::abs(b.t-e->hit.top)<.001f);assert(std::abs(b.r-e->hit.right)<.001f);}}
void noEditor(){assert(!editor);assert(!find("QOLControlEditor"));assert(app.m_sig_input.num_slots()==2);assert(app.m_sig_input_move.num_slots()==2);for(auto t:touches)assert(t.owner==nullptr);}
void dismissOptions(){if(auto* e=find("OptionsMenu"))remove(e->GetParent(),e,true);}
void startEditor(){if(!find("OptionsMenu"))real::OptionsMenuCreate(find("GUI"),false);openRequested=true;tick();assert(editor&&find("QOLControlEditor"));assert(!find("OptionsMenu"));}
}
int main(){
 char temp[]="/tmp/qol-editor-status-XXXXXX";
 assert(mkdtemp(temp));
 savePath=std::string(temp)+"/";
 bind();
 assert(reinterpret_cast<unsigned char*>(&app.m_sig_input)-reinterpret_cast<unsigned char*>(&app)==kInputSignalOffset);
 assert(reinterpret_cast<unsigned char*>(&app.m_sig_input_move)-reinterpret_cast<unsigned char*>(&app)==kMoveSignalOffset);
 assert(reinterpret_cast<unsigned char*>(&app.m_sig_update)-reinterpret_cast<unsigned char*>(&app)==kUpdateSignalOffset);
 assert(reinterpret_cast<unsigned char*>(&app.m_sig_render)-reinterpret_cast<unsigned char*>(&app)==kRenderSignalOffset);
 postInit();makeWorld();
 assert(!panelChatEnabled());
 auto* panelOption=add(find("GUI"),"panel chat checkbox",0,0,10,10);
 VariantList panelCheckbox;
 panelCheckbox.Get(1).Set(panelOption);
 const int savesBeforePanelToggle=saves;
 set(panelOption,"checked",Variant(uint32_t(1)));
 togglePanelChat(&panelCheckbox);
 assert(panelChatEnabled() && saves==savesBeforePanelToggle+1);
 // Reproduce the failed build's offset: +0x50 is the OS signal, not update.
 int wronglyDispatched=0;
 auto wrong=appSignal(0x50).connect([&](VariantList*){++wronglyDispatched;});
 tick();assert(wronglyDispatched==0);wrong.disconnect();
 set(pref("qolBrowserChatHeight"),Variant(.17f)); // stale failed-build value

 std::array<Geometry,4> stock;for(int i=0;i<4;++i)stock[i]=read(find(kControls[i]));
 int originalCount=Entity::alive;
 for(int pass=0;pass<20;++pass){updateTouch();tick();for(int i=0;i<4;++i){auto g=read(find(kControls[i]));assert(g.p==stock[i].p);assert(g.s==stock[i].s);}}
 assert(app.m_sig_update.num_slots()==1);
 // Repeated toggles retain entity identities/counts and restore exact stock sizes.
 for(int cycle=0;cycle<10;++cycle){
  set(pref(kHandles),Variant(uint32_t(1)));
  set(pref(kEnabled),Variant(uint32_t(1)));tick();updateTouch();auto once=current;
  assert(std::abs(vec(find("ConsoleGrab"),"pos2d").y-H*.2f)<.001f);
  assert(current==defaults); // central backpack must not lift the outer row
  assert(std::abs(box(find("LogRectBG")).l)<.001f);
  assert(std::abs(vec(find("LogRectBG"),"size2d").x-W*934/1024)<.001f);
  assert(std::abs(box(find("ConsoleLog")).l-10)<.001f);
  assert(std::abs(lastChatScale-1.25f)<.001f);
  assert(std::abs(box(find("MENU")).l-(W*934/1024+W*10/1024))<.001f);
  assert(std::abs(box(find("MENU")).t-H*10/768)<.001f);
  assert(vec(inventoryHandle(),"size2d")==vec(find("ConsoleGrab"),"size2d"));
  assert(find("ConsoleGrab")->GetVar("touchPadding")->GetRect()==Rectf(5,10,5,10));
  assert(inventoryHandle()->GetVar("touchPadding")->GetRect()==Rectf(5,10,5,0));
  assert(vec(find("ConsoleGrab"),"size2d").x>200); // browser's 445 PPI table, not native DisplayMetrics
  for(int k=0;k<20;++k){tick();updateTouch();assert(current==once);checkHitboxes();}
  assert(Entity::alive==originalCount);
  assert(find("ConsoleGrab")->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString()=="interface/handle_horizontal.rttex");
  assert(inventoryHandle()->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString()=="interface/handle_horizontal.rttex");
  set(pref(kEnabled),Variant(uint32_t(0)));set(pref(kHandles),Variant(uint32_t(0)));tick();updateTouch();
  for(int i=0;i<4;++i){auto g=read(find(kControls[i]));assert(g.p==stock[i].p);assert(g.s==stock[i].s);}
  assert(Entity::alive==originalCount);
 }
 set(pref(kHandles),Variant(uint32_t(1)));
 set(pref(kEnabled),Variant(uint32_t(1)));tick();updateTouch();
 // Native drag callbacks must not re-interpolate the physical handle size.
 // Match browser font threshold rather than the stock 4.03 2300 threshold.
 float originalW=W;W=2400;assert(logScale()==1.25f);W=2600;assert(logScale()==1.6f);W=originalW;
 auto handleSize=vec(find("ConsoleGrab"),"size2d");
 for(int k=0;k<50;++k){logChanged(nullptr);tick();assert(vec(find("ConsoleGrab"),"size2d")==handleSize);}

 // Native tab/coupling callbacks are bypassed in browser mode. Dragging a
 // non-overlapping log must leave the live inventory parent and handle alone.
 int legacyBefore=legacyLogCalls;
 CL_Vec2f itemsBefore=vec(find("ItemsParent"),"pos2d"),grabBefore=vec(inventoryHandle(),"pos2d");
 for(float fraction:{.25f,.3f,.4f,.55f}){pos(find("ConsoleGrab"),W*.5f,H*fraction);tick();assert(vec(find("ItemsParent"),"pos2d")==itemsBefore);assert(vec(inventoryHandle(),"pos2d")==grabBefore);}
 assert(legacyLogCalls==legacyBefore);
 // Resolve the authoritative inventory handle even if another handle is fading.
 Entity* live=inventoryHandle();auto* fading=add(find("ItemsParent"),"InventoryGrab",W*.5f,0,120,90,2);handleArt(fading);
 auto& kids=find("ItemsParent")->children;std::rotate(kids.begin(),kids.end()-1,kids.end());
 fading->tagged=true;assert(find("InventoryGrab")==live);assert(inventoryHandle()==live);chatDirty=true;tick();
 assert(live->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString()=="interface/handle_horizontal.rttex");remove(fading->GetParent(),fading,true);
 pos(find("ConsoleGrab"),W*.5f,H*.2f);tick();
 // A renderer with the right filename may still hold the old surface.
 auto* backpackRenderer=live->GetComponentByName("OverlayRender");
 backpackRenderer->surface=&stockSurface;
 drawOverlay(backpackRenderer,nullptr);
 assert(drawnSurface==&horizontalSurface);
 const int afterSurfaceLookup=surfaceLookups;
 for (int frame=0;frame<20;++frame) { tick(); drawOverlay(backpackRenderer,nullptr); }
 assert(drawnSurface==&horizontalSurface && surfaceLookups==afterSurfaceLookup);
 backpackRenderer->surface=&stockSurface;
 set(pref(kHandles),Variant(uint32_t(0)));tick();
 drawOverlay(backpackRenderer,nullptr);
 assert(drawnSurface==&stockSurface);
 set(pref(kHandles),Variant(uint32_t(1)));tick();
 // Inputs created after enabling already use the active native log width.
 float browserWidth=info(0xa0);auto* input=add(find("GUI"),"ConsoleInputBG",0,180,browserWidth,50);
 tick();assert(vec(input,"size2d").x==browserWidth);
 auto* inputScroll=add(input,"ChatTextScroll",18,0,500,50);
 auto* inputField=add(inputScroll,"ConsoleInputBox",0,3,200,35);
 auto* textRenderer=&inputField->components["InputTextRender"];
 set(textRenderer->GetVar("text"),Variant(std::string(" s")));
 tick();
 assert(box(inputField).l-box(input).l==8);
 assert(box(inputScroll).l==box(input).l);
 assert(textRenderer->GetVar("text")->GetString()==" s");
 set(pref(kEnabled),Variant(uint32_t(0)));tick();assert(std::abs(vec(input,"size2d").x-stockLogWidth)<.001f);assert(vec(inputScroll,"pos2d").x==18);
 set(pref(kEnabled),Variant(uint32_t(1)));tick();assert(vec(input,"size2d").x==browserWidth);
 remove(input->GetParent(),input,true);
 tick();
 assert(std::abs(box(find("LogRectBG")).b-vec(find("ConsoleGrab"),"pos2d").y)<.001f);
 // A typing bar can temporarily push the handle below the closed log.
 auto* typingGrab=find("ConsoleGrab");
 pos(typingGrab,W*.5f,0);
 auto* createdInput=createChatInput(true);
 tick();
 assert(vec(typingGrab,"pos2d").y==60 && createdInput==find("ConsoleInputBG"));
 assert(std::abs(box(find("ConsoleInputBG")).b-60)<.001f);
 int typingPeer=0;
 sendPacket(2,"action|input\n|text|/respawn",&typingPeer);
 killChatInput(false);
 tick();
 assert(sentPacket=="action|respawn\n" && vec(typingGrab,"pos2d").y==0);
 assert(!find("ConsoleInputBG") && box(find("LogRectBG")).b==0);
 for(float originalHeight:{16.f,180.f}) {
  pos(typingGrab,W*.5f,originalHeight);
  createChatInput(false);tick();
  killChatInput(false);tick();
  assert(vec(typingGrab,"pos2d").y==originalHeight);
  assert(std::abs(box(find("LogRectBG")).b-originalHeight)<.001f);
 }
 // The preferences are independent and native console availability, not a
 // gameplay flag, controls whether the layout can be applied.
 auto* grab=find("ConsoleGrab");
 auto filename=[](Entity* e){return e->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString();};
 set(pref(kHandles),Variant(uint32_t(0)));tick();
 assert(filename(grab)=="interface/handle_big.rttex");
 assert(filename(live)=="interface/handle_big.rttex");
 assert(box(find("LogRectBG")).l==0);
 set(pref(kHandles),Variant(uint32_t(1)));
 set(pref(kEnabled),Variant(uint32_t(0)));tick();
 assert(filename(grab)==kHorizontal && filename(live)==kHorizontal);
 assert(box(find("LogRectBG")).l==50);
 app.logic.m_pWorld=nullptr;
 set(pref(kEnabled),Variant(uint32_t(1)));tick();
 assert(box(find("LogRectBG")).l==0);
 app.logic.m_pWorld=reinterpret_cast<decltype(app.logic.m_pWorld)>(1);
 auto* hud=find("MENU");
 scale(hud,{.8f,.8f});
 pos(grab,W*.5f,H*.24f);tick();
 assert(vec(hud,"scale2d")==CL_Vec2f(.8f,.8f));
 pos(grab,W*.5f,H*.2f);tick();
 assert(reloads>0);
 // The existing HUD constructor sees stock width even during browser mode;
 // its translated parent does not offset the browser's absolute coordinates.
 float before=info(0xa0), previous=beginHUD();assert(info(0xa0)==stockLogWidth);
 endHUD(previous);assert(info(0xa0)==before);
 auto* menu=find("GameMenu");pos(menu,17,9);chatDirty=true;tick();
 assert(std::abs(box(find("MENU")).l-(browserWidth+W*10/1024))<.001f);
 pos(menu,0,0);chatDirty=true;tick();
 auto* hiddenLoading=add(find("GUI"),"LoadingMessage",0,0,W,H);
 hiddenLoading->GetVar("alpha")->Set(0.f);tick();assert(!menuOpen());
 remove(hiddenLoading->GetParent(),hiddenLoading,true);
 // Closing worldwide chat must not collapse the connection-screen log.
 const float savedChat=number("qolBrowserChatHeight",.2f);
 pos(grab,W*.5f,0);
 grabEnd(nullptr);
 assert(number("qolBrowserChatHeight",.2f)==0.f);
 auto* select=add(find("GUI"),"WorldSelectMenu",0,0,W,H);
 set(grab,"alpha",Variant(0.f));
 set(grab,"disabled",Variant(uint32_t(1)));
 tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.16f)<.001f);
 assert(!shown(grab));
 auto* connection=add(find("GUI"),"InitConnection",0,0,W,H);
 set(connection,"alpha",Variant(0.f));
 assert(initConnection()==connection);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-H*350.f/768.f)<.001f);
 assert(shown(grab) && grab->GetVar("disabled")->GetUINT32()==0 && showGrabCalls==1);
 // Send actual input through the adapter while an old selection menu is present.
 int leakedGrabTouches=0;
 const auto catchGrabTouches=[&](VariantList* args) {
  if (touches[args->Get(2).GetUINT32()].owner!=find("ConsoleLogParent")) ++leakedGrabTouches;
 };
 auto grabInput=app.m_sig_input.connect(0,catchGrabTouches);
 auto grabMove=app.m_sig_input_move.connect(0,catchGrabTouches);
 info(0x88)=H*.05f; info(0x84)=H*.55f;
 for (float fraction:{.33f,.50f,.29f,.65f}) {
  const Box handle=box(grab);
  const float destination=handle.cy()+H*fraction-vec(grab,"pos2d").y;
  send(0,handle.cx(),handle.cy());
  const int beforeMoves=geometryNotifications, beforeText=textSetups;
  for (int move=0;move<10;++move) send(2,handle.cx(),destination-10+move);
  send(1,handle.cx(),destination);
  assert(geometryNotifications==beforeMoves);
  // A delayed write from the old screen must not undo the user's drag.
  pos(grab,W*.5f,H*.2f);
  set(grab,"alpha",Variant(0.f));
  tick();
  assert(shown(grab) && std::abs(vec(grab,"pos2d").y-H*std::min(fraction,.55f))<.001f);
  assert(textSetups==beforeText); // height-only frames never rebuild text or the HUD
 }
 grabInput.disconnect();
 grabMove.disconnect();
 const float beforeDialog=vec(grab,"pos2d").y;
 auto* dialog=dialogMenu(find("GUI"),"test");
 assert(panelChat.active && nativeChatHides==0);
 tick();
 assert(vec(grab,"pos2d").y==beforeDialog);
 advanceChatTween(.5f);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-beforeDialog/2)<.001f);
 // The active handle is drawn above the modal graphics.
 auto* modalHandle=&grab->components["OverlayRender"];
 EntityComponent modalBackground;
 auto paintDialog=app.m_sig_render.connect(0,[&](VariantList* args) {
  drawOverlay(modalHandle,args);drawOverlay(&modalBackground,args);
 });
 VariantList dialogPaint;
 dialogPaint.Get(0).Set(CL_Vec2f(0,0));
 renderOrder.clear();
 app.m_sig_render(&dialogPaint);
 assert((renderOrder==std::vector<EntityComponent*>{&modalBackground,modalHandle}));
 paintDialog.disconnect();
 advanceChatTween(1);
 tick();
 assert(vec(grab,"pos2d").y==0 && shown(grab) && box(find("LogRectBG")).b<=0);
 const Box collapsedHandle=box(grab);
 send(0,collapsedHandle.cx(),collapsedHandle.cy());
 send(1,collapsedHandle.cx(),collapsedHandle.cy());
 advanceChatTween(.5f);
 tick();
 assert(vec(grab,"pos2d").y>0 && vec(grab,"pos2d").y<beforeDialog);
 const Box movingHandle=box(grab);
 send(0,movingHandle.cx(),movingHandle.cy());
 assert(!n.component(grab,kChatInterpolator,false));
 send(2,movingHandle.cx(),movingHandle.cy()+H*.18f-vec(grab,"pos2d").y);
 send(1,movingHandle.cx(),movingHandle.cy()+H*.18f-vec(grab,"pos2d").y);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.18f)<.001f);
 killDialog(dialog,true,false);
 assert(nativeChatShows==0 && !panelChat.active);
 advanceChatTween(.5f);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-(H*.18f+beforeDialog)/2)<.001f);
 remove(dialog->GetParent(),dialog,true);
 advanceChatTween(1);
 tick();
 assert(shown(grab) && std::abs(vec(grab,"pos2d").y-beforeDialog)<.001f);
 assert(leakedGrabTouches==0 && showGrabCalls==1);
 assert(number("qolBrowserChatHeight",.2f)==0.f);
 assert(initConnection()==connection);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-H*350.f/768.f)<.001f);
 set(connection,"alpha",Variant(1.f));
 // A tween or drag from the preceding panel must not survive screen entry.
 panelChat.active=true;
 panelChat.height=.9f;
 n.morph(grab,kChatPosition,{W*.5f,H*.95f},500,1,0);
 assert(worldSelect(find("GUI"),"",false)==select);
 assert(!panelChat.active && !n.component(grab,kChatInterpolator,false));
 tick();
 assert(!shown(grab) && std::abs(vec(grab,"pos2d").y-H*.16f)<.001f);
 for (bool fromWorld:{false,true,true}) {
  pos(grab,W*.5f,H*.53f);
  set(grab,"alpha",Variant(1.f));
  set(grab,"disabled",Variant(uint32_t(0)));
  assert(worldSelect(find("GUI"),"",fromWorld)==select);
  // Simulate a late stock ShowMenus tween from the screen we just left.
  pos(grab,W*.5f,H*.51f);
  set(grab,"alpha",Variant(1.f));
  set(grab,"disabled",Variant(uint32_t(0)));
  n.morph(grab,kChatPosition,{W*.5f,H*.48f},500,1,0);
  tick();
  assert(!shown(grab) && grab->GetVar("disabled")->GetUINT32()==1);
  assert(std::abs(vec(grab,"pos2d").y-H*.16f)<.001f);
  const Box hiddenHandle=box(grab);
  send(0,hiddenHandle.cx(),hiddenHandle.cy());
  assert(!chatDrag.grab);
  send(2,hiddenHandle.cx(),hiddenHandle.cy()+25);
  send(1,hiddenHandle.cx(),hiddenHandle.cy()+25);
  tick();
  assert(!chatDrag.grab && std::abs(vec(grab,"pos2d").y-H*.16f)<.001f);
 }
 remove(connection->GetParent(),connection,true);
 remove(select->GetParent(),select,true);
 tick();
 assert(shown(grab) && vec(grab,"pos2d").y==0.f);
 // The Menu -> Options -> OptionsPage path keeps one pre-menu height.
 pos(grab,W*.5f,H*.37f);
 auto* pause=pauseMenu(find("GUI"));
 hideMenus(false,false,false,true);
 assert(nativeChatHides==0 && panelChat.active);
 advanceChatTween(.5f);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.185f)<.001f);
 advanceChatTween(1);tick();
 assert(vec(grab,"pos2d").y==0);
 auto* nestedOptions=optionsMenu(find("GUI"),false);
 remove(pause->GetParent(),pause,true);
 tick();
 assert(panelChat.active && vec(grab,"pos2d").y==0);
 auto* page=add(find("GUI"),"OptionsPage",0,0,W,H);
 remove(nestedOptions->GetParent(),nestedOptions,true);
 tick();
 assert(panelChat.active && vec(grab,"pos2d").y==0);
 remove(page->GetParent(),page,true);
 nestedOptions=optionsMenu(find("GUI"),false);
 tick();
 assert(panelChat.active && vec(grab,"pos2d").y==0);
 const Box menuHandle=box(grab);
 send(0,menuHandle.cx(),menuHandle.cy());
 send(2,menuHandle.cx(),menuHandle.cy()+H*.12f);
 send(1,menuHandle.cx(),menuHandle.cy()+H*.12f);
 tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.12f)<.001f);
 showMenus(false,false,true,false); // Option's slide-out entity still exists.
 assert(nativeChatShows==0 && !panelChat.active);
 advanceChatTween(.5f);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.245f)<.001f);
 remove(nestedOptions->GetParent(),nestedOptions,true);
 advanceChatTween(1);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.37f)<.001f);
 // Direct Options entry also restores a previously collapsed log.
 pos(grab,W*.5f,0);
 auto* directOptions=optionsMenu(find("GUI"),false);
 advanceChatTween(1);tick();
 const Box closedMenuHandle=box(grab);
 send(0,closedMenuHandle.cx(),closedMenuHandle.cy());
 send(1,closedMenuHandle.cx(),closedMenuHandle.cy());
 advanceChatTween(1);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.2f)<.001f);
 remove(directOptions->GetParent(),directOptions,true);
 tick();
 advanceChatTween(1);tick();
 assert(vec(grab,"pos2d").y==0);
 pos(grab,W*.5f,H*.37f);
 auto* worldDialog=dialogMenu(find("GUI"),"test world");
 advanceChatTween(1);tick();
 assert(vec(grab,"pos2d").y==0);
 remove(worldDialog->GetParent(),worldDialog,true);
 tick();
 advanceChatTween(1);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.37f)<.001f);
 assert(number("qolBrowserChatHeight",.2f)==0.f);
 set(pref(kEnabled),Variant(uint32_t(0)));tick();
 hideMenus(false,false,false,true);advanceChatTween(1);tick();
 showMenus(false,false,false,false);advanceChatTween(1);tick();
 assert(nativeChatHides==1 && nativeChatShows==1);
 // Stock capture bypasses only the dialog drag gate. The original resize
 // path and dismissal animation still run and the gesture stays temporary.
 pos(grab,W*.47f,H*.3f);
 auto* stockDialog=dialogMenu(find("GUI"),"stock dialog");
 advanceChatTween(.5f);tick();
 assert(panelChat.dialog==stockDialog && !panelChat.active);
 const auto stockWidth=vec(find("LogRectBG"),"size2d").x;
 const auto stockStart=vec(grab,"pos2d");
 const Box stockHandle=box(grab);
 const int beforeStockDrag=legacyLogCalls, beforeStockSave=saves;
 int stockClaims=0;
 auto countStockClaims=[&](VariantList* args) {
  if (touches[args->Get(2).GetUINT32()].owner==find("ConsoleLogParent")) ++stockClaims;
 };
 auto stockInput=app.m_sig_input.connect(0,countStockClaims);
 auto stockMove=app.m_sig_input_move.connect(0,countStockClaims);
 send(0,10,300);send(1,10,300); // An unrelated dialog touch is untouched.
 assert(stockClaims==0);
 send(0,stockHandle.cx(),stockHandle.cy());
 send(2,stockHandle.cx(),stockHandle.cy()+H*.12f);
 assert(!n.component(grab,kChatInterpolator,false));
 send(1,stockHandle.cx(),stockHandle.cy()+H*.16f);
 assert(stockClaims==3 && !chatDrag.grab);
 assert(std::abs(vec(grab,"pos2d").y-stockStart.y-H*.16f)<.001f);
 assert(vec(grab,"pos2d").x==stockStart.x);
 assert(legacyLogCalls>beforeStockDrag && saves==beforeStockSave);
 assert(vec(find("LogRectBG"),"size2d").x==stockWidth);
 stockInput.disconnect();stockMove.disconnect();
 const Box releasedHandle=box(grab);
 send(0,releasedHandle.cx(),releasedHandle.cy());
 assert(chatDrag.grab==grab);
 killDialog(stockDialog,true,false);
 assert(!chatDrag.grab);
 send(1,releasedHandle.cx(),releasedHandle.cy());
 remove(stockDialog->GetParent(),stockDialog,true);
 advanceChatTween(1);tick();
 assert(nativeChatHides==2 && nativeChatShows==2);
 assert(std::abs(vec(grab,"pos2d").y-H*.2f)<.001f);
 auto* stockPause=pauseMenu(find("GUI"));
 hideMenus(false,false,false,true);
 advanceChatTween(1);tick();
 const Box chatButton=box(find("CHAT"));
 send(0,chatButton.cx(),chatButton.cy());send(1,chatButton.cx(),chatButton.cy());
 assert(chatActivations==1 && find("ConsoleInputBox"));
 killChatInput(false);
 const Box pauseHandle=box(grab);
 send(0,pauseHandle.cx(),pauseHandle.cy());send(1,pauseHandle.cx(),pauseHandle.cy());
 advanceChatTween(1);tick();
 assert(vec(grab,"pos2d").y>0);
 int peer=0;
 sendPacket(2,"action|input\n|text|/respawn",&peer);
 assert(sentType==2 && sentPeer==&peer && sentPacket=="action|respawn\n");
 sendPacket(2,"action|input\n|text|/respawn later",&peer);
 assert(sentPacket=="action|input\n|text|/respawn later");
 sendPacket(3,"action|input\n|text|/respawn",&peer);
 assert(sentType==3 && sentPacket=="action|input\n|text|/respawn");
 set(panelOption,"checked",Variant(uint32_t(0)));togglePanelChat(&panelCheckbox);tick();
 send(0,chatButton.cx(),chatButton.cy());send(1,chatButton.cx(),chatButton.cy());
 assert(!panelChatEnabled() && chatActivations==1 && !find("ConsoleInputBox"));
 remove(stockPause->GetParent(),stockPause,true);
 showMenus(false,false,true,false);advanceChatTween(1);tick();
 auto* originalDialog=dialogMenu(find("GUI"),"stock dialog off");
 advanceChatTween(1);tick();
 const Box nativeHandle=box(grab);
 send(0,nativeHandle.cx(),nativeHandle.cy());
 send(2,nativeHandle.cx(),nativeHandle.cy()+100);send(1,nativeHandle.cx(),nativeHandle.cy()+100);
 assert(!chatDrag.grab && vec(grab,"pos2d").y==0);
 killDialog(originalDialog,true,false);remove(originalDialog->GetParent(),originalDialog,true);
 advanceChatTween(1);tick();
 // Toggle on from inside Options, where the native height is already collapsed.
 set(pref(kEnabled),Variant(uint32_t(1)));tick();
 pos(grab,W*.5f,H*.38f);
 auto* toggleOptions=optionsMenu(find("GUI"),false);
 hideMenus(false,false,false,true);
 advanceChatTween(1);tick();
 assert(!panelChat.active && vec(grab,"pos2d").y==0);
 set(panelOption,"checked",Variant(uint32_t(1)));togglePanelChat(&panelCheckbox);tick();
 assert(panelChat.active && std::abs(panelChat.before-.38f)<.001f);
 advanceChatTween(1);tick();
 set(panelOption,"checked",Variant(uint32_t(0)));togglePanelChat(&panelCheckbox);tick();
 assert(!panelChat.active && !animatedChatGrab);
 advanceChatTween(1);tick();
 remove(toggleOptions->GetParent(),toggleOptions,true);
 showMenus(false,false,true,false);advanceChatTween(1);tick();
 // Exercise all four combinations. The host models the already-working
 // native Options drag only when web layout hands input to the game.
 for (uint32_t web:{0u,1u}) for (uint32_t interactive:{0u,1u}) {
  set(pref(kEnabled),Variant(web));
  set(panelOption,"checked",Variant(interactive));togglePanelChat(&panelCheckbox);tick();
  auto* choice=optionsMenu(find("GUI"),false);
  hideMenus(false,false,false,true);
  advanceChatTween(1);tick();
  const Box handle=box(grab);
  int nativeMoves=0;
  auto nativeOptionsInput=app.m_sig_input_move.connect(0,[&](VariantList* args){
   const unsigned finger=args->Get(2).GetUINT32();
   if(!touches[finger].handled){++nativeMoves;pos(grab,W*.5f,90);}
  });
  send(0,handle.cx(),handle.cy());
  send(2,handle.cx(),handle.cy()+90);
  send(1,handle.cx(),handle.cy()+90);
  tick();
  assert(std::abs(vec(grab,"pos2d").y-90)<.001f);
  assert(nativeMoves==(web?0:1));
  nativeOptionsInput.disconnect();
  remove(choice->GetParent(),choice,true);
  showMenus(false,false,true,false);advanceChatTween(1);tick();
 }
 // Respawn from the native pause button must ignore a stale native restore height.
 set(panelOption,"checked",Variant(uint32_t(0)));togglePanelChat(&panelCheckbox);tick();
 pos(grab,W*.5f,H*.12f);
 auto* respawnMenu=pauseMenu(find("GUI"));
 hideMenus(false,false,false,true);advanceChatTween(1);tick();
 const float nativeSavedHeight=H*.55f;
 info(0x7c)=nativeSavedHeight;
 sendPacket(2,"action|respawn\n",&peer);
 remove(respawnMenu->GetParent(),respawnMenu,true);
 showMenus(false,false,true,false);
 advanceChatTween(1);tick();
 assert(std::abs(vec(grab,"pos2d").y-H*.12f)<.001f && info(0x7c)==nativeSavedHeight);
 info(0x7c)=H*.2f;
 // Layout changes inside Options keep the live height, even when
 // Interactive chat normally collapses the log on entering a menu.
 auto* webOption=add(find("GUI"),"web chat checkbox",0,0,10,10);
 VariantList webCheckbox;
 webCheckbox.Get(1).Set(webOption);
 for (uint32_t interactive:{0u,1u}) {
  set(pref(kEnabled),Variant(uint32_t(0)));tick();
  set(panelOption,"checked",Variant(interactive));togglePanelChat(&panelCheckbox);
  auto* switchingOptions=optionsMenu(find("GUI"),false);
  hideMenus(false,false,false,true);
  advanceChatTween(1);tick();
  const float openedHeight=H*.26f;
  pos(grab,W*.5f,openedHeight);
  set(webOption,"checked",Variant(uint32_t(1)));toggle(&webCheckbox);tick();
  assert(chatStyled && vec(grab,"pos2d").y==openedHeight);
  assert(panelChat.active==(interactive==1));
  assert(!n.component(grab,kChatInterpolator,false));
  const float changedHeight=H*.31f;
  if (panelChat.active) panelChat.height=changedHeight/H;
  pos(grab,W*.5f,changedHeight);tick();
  set(webOption,"checked",Variant(uint32_t(0)));toggle(&webCheckbox);tick();
  assert(!chatStyled && !panelChat.active && vec(grab,"pos2d").y==changedHeight);
  assert(!n.component(grab,kChatInterpolator,false));
  assert(grab->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString()==kHorizontal);
  remove(switchingOptions->GetParent(),switchingOptions,true);
  showMenus(false,false,true,false);advanceChatTween(1);tick();
 }
 remove(webOption->GetParent(),webOption,true);
 set(panelOption,"checked",Variant(uint32_t(1)));togglePanelChat(&panelCheckbox);
 remove(panelOption->GetParent(),panelOption,true);
 set(pref(kEnabled),Variant(uint32_t(1)));tick();
 set(pref("qolBrowserChatHeight"),Variant(savedChat));
 pos(grab,W*.5f,H*savedChat);
 tick();
 // The native dialog creates prefixed entities, but the command and
 // all picker selections stay local.
 const std::string beforeWeatherPacket=sentPacket;
 const auto testPickerWorldTouches=[&](bool allowed) {
  n.levelTouch=+[](void*,const CL_Vec2f&,bool expected) {
   assert(dialogIsOpen(nullptr)!=expected);
  };
  std::array<unsigned char,0xc4> component{};
  float x=W*.25f;
  std::memcpy(component.data()+0xbc,&x,sizeof(x));
  levelTouch(component.data(),CL_Vec2f(500,600),allowed);
  x=W*.75f;
  std::memcpy(component.data()+0xbc,&x,sizeof(x));
  levelTouch(component.data(),CL_Vec2f(500,600),false);
  assert(dialogIsOpen(nullptr));
 };
 const auto testPickerControls=[&] {
  Entity* leftControl=find(kControls[0]);
  EntityComponent* input=&leftControl->components["TouchHandlerArcade"];
  assert(input && !nativeControlsDisabled && dialogIsOpen(nullptr));
  const unsigned previous=pref(kOverlapChat)->GetUINT32();
  set(pref(kOverlapChat),Variant(uint32_t(0)));
  const Box bounds=box(leftControl);
  const int count=nativeControlEvents;
  input->arcadeRect={1200,500,1400,700};
  send(0,bounds.cx(),bounds.cy(),1);
  assert(touches[1].owner==leftControl);
  send(2,bounds.cx(),bounds.cy(),1);
  send(1,bounds.cx(),bounds.cy(),1);
  assert(dialogIsOpen(nullptr));
  assert(nativeControlEvents==count+3 && input->activeFinger==-1);
  set(pref(kOverlapChat),Variant(previous));
 };
 const auto openWeatherPicker=[&] {
  sendPacket(2,"action|input\n|text|/weather",&peer);
  assert(sentPacket==beforeWeatherPacket && !localPreviewDialog);
  nativeKeyboard=true;
  tick();
  assert(!localPreviewDialog && weatherRequest.id==kOpenWeatherDialog);
  nativeKeyboard=false;
  tick();
  assert(localPreviewDialog && weatherStatus()=="Picker - dialog ready" && weatherActivations==0);
  testPickerWorldTouches(false);
  testPickerControls();
  const Box first=box(find("_button_qol_weather_1",localPreviewDialog));
  const Box second=box(find("_button_qol_weather_2",localPreviewDialog));
  const Box nextRow=box(find("_button_qol_weather_5",localPreviewDialog));
  assert(first.t==second.t && first.r<second.l && first.b<nextRow.t);
  Entity* panel=find("QolPickerPanel",localPreviewDialog);
  assert(panel && shown(panel) && !shown(find("scroll",localPreviewDialog)));
  assert(panel->GetVar("color")->GetUINT32()==kPickerPanelColor && pickerOpens>0);
  const Box buttonBackground=box(find("BGRect_button_qol_weather_1",panel));
  assert(buttonBackground.w()>first.w() && buttonBackground.h()>first.h());
  assert(std::abs(buttonBackground.cx()-first.cx())<.001f && first.cy()<buttonBackground.cy());
  assert(!n.component(localPreviewDialog,"RectRender",false));
  assert(contains(box(panel),CL_Vec2f(nextRow.r,nextRow.b)));
  assert(!find("input_string|qol_heatwave_rgb",localPreviewDialog));
 };
 const auto clickWeatherButton=[&](const std::string& name) {
  VariantList weatherButton;
  Entity* clicked=find(name,localPreviewDialog);
  assert(clicked);
  weatherButton.Get(1).Set(clicked);
  auto* click=clicked->GetFunction("OnButtonSelected");
  if (!click->sig_function.empty()) click->sig_function(&weatherButton);
  else selectDialogButton(&weatherButton);
 };
 const auto finishWeatherDialog=[&] {
  assert(localPreviewDialog && localPreviewDialog->GetName()=="GenericDialogClosing");
  if (Entity* panel=find("QolPickerPanel",localPreviewDialog)) {
   assert(pickerCloses>0 && panel->GetVar("alpha")->GetFloat()==0.f);
   Entity* label=find(importedCatalog==ImportedCatalog::Clothing ? "ImportedDetail" :
       importedCatalog!=ImportedCatalog::None ? "ImportedTitle" :
       punchEffectsDialog ? "EffectsTitle" : wardrobeDialog ? "QolWardrobeDetail" : "WeatherTitle",panel);
   assert(label && label->GetVar("alpha")->GetFloat()==0.f);
  }
  remove(localPreviewDialog->GetParent(),localPreviewDialog,true);
  tick();
 };
 openWeatherPicker();
 Entity* originalWeatherDialog=localPreviewDialog;
 for (const auto& weather:game::local_weather::kChoices) {
  std::string parameter;
  const std::string weatherButton="_button_"+previewButtonId("weather",weather.id);
  if (!find(weatherButton,localPreviewDialog)) {
   clickWeatherButton("_button_qol_weather_next");
   finishWeatherDialog();
   originalWeatherDialog=localPreviewDialog;
  }
  if (const char* field=weatherField(weather.id)) {
   clickWeatherButton("_button_"+previewButtonId("weather",weather.id));
   finishWeatherDialog();
   originalWeatherDialog=localPreviewDialog;
   assert(weatherForm==weather.id && weatherActivations==0);
   parameter=weather.id==game::local_weather::kHeatwave ? "20 40 60" : "14";
   auto* input=find(std::string("input_string|")+field,localPreviewDialog);
   *input->components["InputTextRender"].GetVar("text")=Variant(parameter);
  }
  clickWeatherButton("_button_"+previewButtonId("weather",weather.id));
  tick();
  assert(find("GenericDialog")==originalWeatherDialog && !weatherDialogCancelled);
  assert(previewWeatherId==weather.id && previewWeatherParameter==parameter);
  const std::string prefix=std::string(weather.name)+" - ";
  assert(weatherStatus()==prefix+"initialized, waiting for first render");
  app.m_sig_render(nullptr);
  assert(weatherStatus()==prefix+"first render signal reached");
  if (weatherField(weather.id)) {
   clickWeatherButton("_button_qol_weather_list");
   finishWeatherDialog();
   originalWeatherDialog=localPreviewDialog;
   assert(!weatherForm);
  }
 }
 for (size_t i=weatherPage;i>0;--i) {
  clickWeatherButton("_button_qol_weather_previous");
  finishWeatherDialog();
 }
 originalWeatherDialog=localPreviewDialog;
 auto* keepWeather=find(kKeepWeather,localPreviewDialog);
 keepWeather->GetVar("checked")->Set(uint32_t(1));
 clickWeatherButton(kKeepWeather);
 assert(keepPreview(kKeepWeather));
 clickWeatherButton("_button_qol_weather_11");
 tick();
  assert(find("_button_qol_weather_11",localPreviewDialog)->GetVar("text")->GetString()=="`2Snow`o");
  assert(find("_button_qol_weather_1",localPreviewDialog)->GetVar("text")->GetString()=="`oBeach Blast`o");
 assert(pref(kWeatherId)->GetUINT32()==11);
 const unsigned previousApplies=appliedWeatherCount;
 ++stockBackgroundRevision;
 tick();
 assert(appliedWeatherCount==previousApplies+1 && previewWeatherId==11);
 tick();
 assert(appliedWeatherCount==previousApplies+1);
 // Simulate a relog with preferences loaded and no previously applied renderer.
 auto* savedWorld=app.logic.m_pWorld;
 app.logic.m_pWorld=nullptr;
 restoreRememberedPreviews();
 previewWeatherId=-1;
 app.logic.m_pWorld=reinterpret_cast<void*>(2);
 stockBackgroundRevision=0;
 restoreRememberedPreviews();
 assert(previewWeatherId==-1);
 stockBackgroundRevision=1;
 restoreRememberedPreviews();
 assert(previewWeatherId==11 && appliedWeatherCount==previousApplies+2);
 app.logic.m_pWorld=savedWorld;
 clickWeatherButton("_button_qol_weather_reset");
 tick();
 assert(pref(kWeatherId)->GetUINT32()==0);
 assert(find("GenericDialog")==originalWeatherDialog && !weatherDialogCancelled && weatherResets==1);
 app.m_sig_render(nullptr);
 assert(weatherStatus()=="Server weather - first render signal reached");
 auto* unknown=add(find("scroll_child",localPreviewDialog),"_button_unknown",0,0,150,30);
 clickWeatherButton(unknown->GetName());
 assert(find("GenericDialog")==localPreviewDialog && weatherStatus()=="Picker - unrecognized button");
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 assert(weatherDialogCancelled && weatherResets==1 && avatarIconUpdates==0);
 // Keep the previous known server state when a native preview is rejected.
 weatherApplySucceeds=false;
 requestWeather(14);
 tick();
 assert(weatherResets==1 && weatherStatus()=="Undersea - native preview unavailable");
 requestWeather(kResetWeather);
 tick();
 assert(weatherResets==2 && weatherStatus()=="Server weather - no local preview active");
 weatherApplySucceeds=true;
 sendPacket(2,"action|input\n|text|/items",&peer);
 assert(sentPacket==beforeWeatherPacket);
 tick();
 assert(localPreviewDialog && wardrobeDialog && wardrobeSlot==0);
 const Box panel=box(find("QolPickerPanel",localPreviewDialog));
 assert(std::abs(panel.l-W*.5f)<.01f && panel.r<=W && panel.b<=H);
 assert(!shown(find("scroll",localPreviewDialog)));
 for (const char* id:{"_button_qol_items_80","qolKeepLocalItems","button_cancel"}) {
  const Box element=box(find(id,localPreviewDialog));
  assert(contains(panel,CL_Vec2f(element.l,element.t)) && contains(panel,CL_Vec2f(element.r,element.b)));
 }
 assert(find("_button_qol_items_80",localPreviewDialog));
 assert(find("_button_qol_items_slot_8",localPreviewDialog));
 testPickerWorldTouches(true);
 const auto hatTab=box(find("BGRect_button_qol_items_slot_0",localPreviewDialog));
 const auto shirtTab=box(find("BGRect_button_qol_items_slot_1",localPreviewDialog));
 assert(std::abs(hatTab.w()-shirtTab.w())<.001f && hatTab.h()==shirtTab.h());
 testPickerControls();
 assert(!find("_button_qol_items_388",localPreviewDialog));
 assert(!find("_button_qol_items_100",localPreviewDialog));
 clickWeatherButton("_button_qol_items_slot_4");
 finishWeatherDialog();
 const std::string noFaceButton="_button_qol_items_3774";
 assert(!find("_button_qol_items_65536",localPreviewDialog));
 assert(wardrobeSlot==4 && find(noFaceButton,localPreviewDialog));
 clickWeatherButton(noFaceButton);
 tick();
 assert(wardrobeFixtureSlots[4]==3774 && find("QolWardrobeDetail",localPreviewDialog)->GetVar("text")->GetString()=="`2No-Face`o");
 auto* noFaceHit=find("_button_qol_items_3774",localPreviewDialog);
 auto* itemIcon=find("WardrobeIcon",noFaceHit->GetParent());
 assert(n.component(itemIcon,"ItemRender",false)->GetVar("fixtureItemBox")->GetUINT32()==kGreenItemBox);
 assert(!find("SelectedItemOutline",noFaceHit->GetParent()));
 assert(find(noFaceButton,localPreviewDialog)->GetParent()->GetVar("alpha")->GetFloat()==1.f);
 clickWeatherButton("_button_qol_items_slot_5");
 finishWeatherDialog();
 assert(wardrobeSlot==5 && find("_button_qol_items_100",localPreviewDialog));
 clickWeatherButton("_button_qol_items_100");
 tick();
 assert(localPreviewDialog && wardrobeChoice==100 && avatarIconUpdates==0);
 assert(find("QolWardrobeDetail",localPreviewDialog)->GetVar("text")->GetString()=="`2Legendary Dragon`o");
 clickWeatherButton("_button_qol_items_slot_6");
 finishWeatherDialog();
 assert(find("_button_qol_items_200",localPreviewDialog));
 assert(!find("_button_qol_items_326",localPreviewDialog));
 clickWeatherButton("_button_qol_items_200");
 tick();
 assert(localPreviewDialog && wardrobeChoice==200 && wardrobeFixtureSlots[5]==100);
 auto* keepItems=find(kKeepItems,localPreviewDialog);
 keepItems->GetVar("checked")->Set(uint32_t(1));
 clickWeatherButton(kKeepItems);
 assert(keepPreview(kKeepItems) && !previewPreference(kItemsSelection).empty());
 const auto remembered=wardrobeFixtureSlots;
 auto* rememberedWorld=app.logic.m_pWorld;
 app.logic.m_pWorld=nullptr;
 restoreRememberedPreviews();
 wardrobeFixtureSlots={};
 app.logic.m_pWorld=reinterpret_cast<void*>(2);
 stockLocalAvatar=reinterpret_cast<void*>(2);
 restoreRememberedPreviews();
 assert(restoredOutfits==1 && wardrobeFixtureSlots==remembered);
 restoreRememberedPreviews();
 assert(restoredOutfits==1);
 app.logic.m_pWorld=rememberedWorld;
 stockLocalAvatar=reinterpret_cast<void*>(1);
 restoreRememberedPreviews();
 clickWeatherButton("_button_qol_items_next");
 finishWeatherDialog();
 assert(wardrobePage==1 && find("_button_qol_items_326",localPreviewDialog));
 assert(!find("_button_qol_items_200",localPreviewDialog));
 clickWeatherButton("_button_qol_items_previous");
 finishWeatherDialog();
 assert(wardrobePage==0 && find("QolWardrobeDetail",localPreviewDialog)->GetVar("text")->GetString()=="`2Phoenix Wings`o");
 const Box firstIcon=box(find("_button_qol_items_200",localPreviewDialog));
 const Box secondIcon=box(find("_button_qol_items_300",localPreviewDialog));
 assert(firstIcon.l>=panel.l && firstIcon.r<secondIcon.l && firstIcon.t==secondIcon.t && secondIcon.r<panel.r);
 clickWeatherButton("_button_qol_items_200");
 tick();
 assert(find("QolWardrobeDetail",localPreviewDialog)->GetVar("text")->GetString()=="`oPhoenix Wings`o");
 auto* wingsIcon=find("WardrobeIcon",find("_button_qol_items_200",localPreviewDialog)->GetParent());
 assert(n.component(wingsIcon,"ItemRender",false)->GetVar("fixtureItemBox")->GetUINT32()==kBlueItemBox);
 clickWeatherButton("_button_qol_items_reset");
 tick();
 assert(localPreviewDialog && wardrobeChoice==0 && wardrobeResets==1 && wardrobeFixtureSlots[4]==0);
 assert(previewPreference(kItemsSelection)=="0 0 0 0 0 0 0 0 0 0 ");
 set(pref(kKeepItems),Variant(uint32_t(0)));
 set(pref(kKeepWeather),Variant(uint32_t(0)));
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 assert(sentPacket==beforeWeatherPacket && avatarIconUpdates==0);
 sendPacket(2,"action|input\ntext|/effects\n",&peer);
 nativeKeyboard=true;
 tick();
 assert(!localPreviewDialog);
 nativeKeyboard=false;
 tick();
 assert(localPreviewDialog && punchEffectsDialog && wardrobePage==0);
 testPickerWorldTouches(true);
 const auto expectedScale=find("_button_qol_effects_0",localPreviewDialog)->GetVar("fixtureFontScale")->GetFloat();
 const Box effectPanel=box(find("QolPickerPanel",localPreviewDialog));
 const Box effect0=box(find("_button_qol_effects_0",localPreviewDialog));
 const Box effect1=box(find("_button_qol_effects_1",localPreviewDialog));
 const Box effect8=box(find("_button_qol_effects_8",localPreviewDialog));
 assert(effectPanel.l>=W*.5f && effect0.r<effect1.l && effect0.b<effect8.t);
 assert(find("_button_qol_effects_8",localPreviewDialog)->GetVar("fixtureFontScale")->GetFloat()==expectedScale);
 const Box leftEffect=box(find("BGRect_button_qol_effects_0",localPreviewDialog));
 const Box rightEffect=box(find("BGRect_button_qol_effects_1",localPreviewDialog));
 assert(rightEffect.l-leftEffect.r<H*.004f);
 testPickerControls();
 clickWeatherButton("_button_qol_effects_0");
 tick();
 assert(punchEffect==0 && find("_button_qol_effects_0",localPreviewDialog)->GetVar("text")->GetString()=="`20 - Fist`o");
 const size_t effectPages=wardrobePageCount();
 for (size_t page=1;page<effectPages;++page) {
  clickWeatherButton("_button_qol_items_next");
  finishWeatherDialog();
  assert(punchEffectsDialog && wardrobePage==page);
  Entity* first=find("_button_"+previewButtonId("effects",static_cast<int>(page*kEffectPageSize)),localPreviewDialog);
  assert(first && first->GetVar("fixtureFontScale")->GetFloat()==expectedScale);
 }
 assert(find("_button_qol_effects_74",localPreviewDialog));
 assert(!find("_button_qol_effects_75",localPreviewDialog));
 clickWeatherButton("_button_qol_effects_74");
 tick();
 assert(punchEffect==74);
 clickWeatherButton("_button_qol_effects_reset");
 tick();
 assert(punchEffect==-1 && localPreviewDialog);
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 assert(sentPacket==beforeWeatherPacket && avatarIconUpdates==0);
 PreviewCameraBlend camera;
 auto now=std::chrono::steady_clock::time_point{};
 assert(camera.shift(&app,true,W*.80f,W,now)==0.f);
 for(int frame=0;frame<30;++frame){
  now+=std::chrono::milliseconds(16);
  camera.shift(&app,true,W*.80f,W,now);
 }
 assert(std::abs(camera.shift(&app,true,W*.80f,W,now)-W*.55f)<.001f);
 assert(camera.shift(&app,true,W*.20f,W,now)==0.f);
 for(int frame=0;frame<30;++frame){
  now+=std::chrono::milliseconds(16);
  camera.shift(&app,false,W*.80f,W,now);
 }
 assert(camera.shift(&app,false,W*.80f,W,now)==0.f);
 assert(camera.shift(&peer,true,W*.80f,W,now)==0.f);
 const auto legacyChoices=n.wardrobeChoices;
 n.wardrobeChoices=+[](){
  return std::vector<game::local_wardrobe::Choice>{{16578,0,"Immortal Giant Eye Head"},{16576,6,"Wrong name"}};
 };
 n.standaloneEffectKey=+[](int id,const char* script)->std::string {
  if ((id==16426 || id==15788) && *script) return script;
  return id==16578 && !*script ? "eye-beam" : "";
 };
 n.selectedStandaloneEffect=+[](){return punchEffect;};
 n.selectConfiguredEffect=+[](int id){punchEffect=id;return true;};
 sendPacket(2,"action|input\n|text|/items2\n",&peer);
 nativeKeyboard=true;
 tick();
 assert(!localPreviewDialog);
 nativeKeyboard=false;
 tick();
 assert(importedCatalog==ImportedCatalog::Clothing && importedRows.size()==479);
 auto* hatHit=find("_button_qol_import_16468",localPreviewDialog);
 assert(hatHit && hatHit->GetVar("text")->GetString().empty());
 auto* hatIcon=find("WardrobeIcon",hatHit->GetParent());
 assert(hatIcon);
 auto* hatFrame=hatIcon->GetComponentByName("ItemRender");
 assert(hatFrame && hatFrame->GetVar("fixtureItemBox")->GetUINT32()==kBlueItemBox);
 const auto preHatOutfit=wardrobeFixtureSlots;
 clickWeatherButton("_button_qol_import_16468");
 tick();
 assert(fixtureImportedClothing==16468 && wardrobeFixtureSlots==preHatOutfit);
 assert(hatFrame->GetVar("fixtureItemBox")->GetUINT32()==kGreenItemBox);
 assert(find("ImportedDetail",localPreviewDialog)->GetVar("text")->GetString()=="`2Sad Jester Cap");
 clickWeatherButton("_button_qol_import_16468");
 tick();
 assert(fixtureImportedClothing==0 && wardrobeFixtureSlots==preHatOutfit);
 assert(hatFrame->GetVar("fixtureItemBox")->GetUINT32()==kBlueItemBox);
 clickWeatherButton("_button_qol_import_16578");
 tick();
 assert(wardrobeChoice==16578);
 clickWeatherButton("_button_qol_import_slot_6");
 finishWeatherDialog();
 assert(wardrobeSlot==6 && importedPage==0);
 clickWeatherButton("_button_qol_import_16576");
 tick();
 assert(fixtureImportedClothing==16576 && find("ImportedDetail",localPreviewDialog)->GetVar("text")->GetString()==
        "`2Immortal Razor Wings");
 clickWeatherButton("_button_qol_import_slot_9");
 finishWeatherDialog();
 tick();
 assert(wardrobeSlot==9 && importedRows.size()==47);
 clickWeatherButton("_button_qol_import_next");
 finishWeatherDialog();
 tick();
 clickWeatherButton("_button_qol_import_5078");
 tick();
 assert(fixtureImportedClothing==5078);
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 n.wardrobeChoices=legacyChoices;

 sendPacket(2,"action|input\ntext|/effects2",&peer);
 tick();
 assert(importedCatalog==ImportedCatalog::Effects && importedRows.size()==2);
 assert(importedRows.front().name=="Sword Slash");
 const auto effectOutfit=wardrobeFixtureSlots;
 const auto previousClothes=fixtureImportedClothing;
 clickWeatherButton("_button_qol_import_16426");
 tick();
 assert(punchEffect==16426 && effectOutfit==wardrobeFixtureSlots && previousClothes==fixtureImportedClothing);
 assert(find("_button_qol_import_16426",localPreviewDialog)->GetVar("text")->GetString()=="`2Sword Slash`o");
 clickWeatherButton("_button_qol_import_82114");
 tick();
 assert(punchEffect==82114 && effectOutfit==wardrobeFixtureSlots && previousClothes==fixtureImportedClothing);
 clickWeatherButton("_button_qol_import_reset");
 tick();
 assert(punchEffect==-1);
 clickWeatherButton("button_cancel");
 finishWeatherDialog();

 sendPacket(2,"action|input\n|text|/weather2",&peer);
 tick();
 assert(importedCatalog==ImportedCatalog::Weather && importedRows.size()==52);
 clickWeatherButton("_button_qol_import_16406");
 tick();
 assert(previewWeatherId==game::local_weather::kParadiseCity);
 assert(weatherStatus().find("Paradise City")==0);
 clickWeatherButton("_button_qol_import_15802");
 assert(find("ImportedDetail",localPreviewDialog)->GetVar("text")->GetString()==
        "`oThis entry needs newer client support");
 while(!find("_button_qol_import_3694",localPreviewDialog)) {
  clickWeatherButton("_button_qol_import_next");
  finishWeatherDialog();
 }
 clickWeatherButton("_button_qol_import_3694");
 finishWeatherDialog();
 assert(weatherForm==game::local_weather::kHeatwave);
 clickWeatherButton("_button_qol_weather_list");
 finishWeatherDialog();
 assert(importedCatalog==ImportedCatalog::Weather && find("_button_qol_import_3694",localPreviewDialog));
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 sendPacket(2,"action|input\ntext|/weather",&peer);
 tick();
 assert(importedCatalog==ImportedCatalog::None && find("_button_qol_weather_1",localPreviewDialog));
 clickWeatherButton("button_cancel");
 finishWeatherDialog();
 assert(sentPacket==beforeWeatherPacket && avatarIconUpdates==0);
 if (n.component(grab,kChatInterpolator,false)) {advanceChatTween(1);tick();}
 // The real Options entry and reset are inside scroll content, never on-world.
 auto* opt=add(find("GUI"),"OptionsMenu",0,0,W,H);auto* content=add(opt,"scroll_child",0,0,W,H);
 auto* editorControlInput=&find("TouchLeft")->components["TouchHandlerArcade"];
 editorControlInput->GetVar("disabled")->Set(uint32_t(0));
 markEditorStep(EditorStep::CreateFrames);
 float y=100;addOptions(content,10,y,1,1);
 assert(find("ctrl_edit",content));assert(find("ctrl_reset",content));
 assert(find("ctrl_status",content));
 assert(find("qol_weather_status",content));
 tick();
 assert(shown(find("ConsoleLogParent")));
 failNextRect=true;
 find("ctrl_edit")->GetFunction("OnButtonSelected")->sig_function(nullptr);tick();
 noEditor();assert(shown(opt));assert(!interruptedEditorStep());
 find("ctrl_edit")->GetFunction("OnButtonSelected")->sig_function(nullptr);tick();
 assert(editor && !find("OptionsMenu"));
 assert(editorControlInput->GetVar("disabled")->GetUINT32()==1);
 assert(std::string(interruptedEditorStep())=="drawing the first editor frame");
 tick();
 assert(!interruptedEditorStep());assert(shown(find("ConsoleLogParent")));
 assert(box(editor->frames[0][1]).w()>0);
 assert(box(find("EditorBar")).w()<W*.7f);
 for (int i=0;i<4;++i) {
  assert(editor->previews[i]->GetVar("alpha")->GetFloat()<.6f);
  assert(box(editor->badgeBackgrounds[i]).w()>box(editor->badges[i]).w());
  assert(box(editor->badgeBackgrounds[i]).h()>box(editor->badges[i]).h());
  assert(box(editor->previews[i])==editor->model->boxes()[i]);
  assert(editor->previews[i]->GetComponentByName("OverlayRender")->GetVar("fileName")->GetString()==kControlArt[i]);
 }
 // Use the actual signal handler for dragging, then a corner resize.
 Box b=editor->model->boxes()[0];float x=b.cx(),cy=b.cy();send(0,x,cy);send(2,x+40,cy-60);send(1,x+40,cy-60);
 assert(editor->model->selected(0));assert(editor->model->boxes()[0].l>b.l);checkHitboxes();
 b=editor->model->boxes()[0];send(0,b.r,b.b);send(2,b.r+45,b.b+30);send(1,b.r+45,b.b+30);checkHitboxes();
 assert(editor->model->boxes()[0].w()>b.w());
 action(4);assert(editor->model->selection()==15);action(5);action(6);checkHitboxes();
 auto saved=editor->model->tuning();action(8);tick();noEditor();assert(find("OptionsMenu") && !find("scroll_child",find("OptionsMenu")));
 assert(editorControlInput->GetVar("disabled")->GetUINT32()==0);
 assert(loadTuning().scale==saved.scale);assert(loadTuning().own_x==saved.own_x);assert(saves>0);
 dismissOptions();tick();auto final=current;updateTouch();final=current;
 for(int k=0;k<50;++k){updateTouch();assert(current==final);checkHitboxes();send(0,200,200);send(1,200,200);assert(current==final);}
 // The original handler overwrites stock widths on both press and release.
 // Customized controls must return to their saved width after a native press.
 const float savedWidth=box(find("TouchLeft")).w();
 assert(std::abs(savedWidth-stock[0].s.x)>.01f);
 resizeControl(0x7a126,true,"TouchLeft");
 assert(std::abs(box(find("TouchLeft")).w()-savedWidth*1.15f)<.001f);
 resizeControl(0x7a126,false,"TouchLeft");
 assert(std::abs(box(find("TouchLeft")).w()-savedWidth)<.001f);
 checkHitboxes();
 const float jumpWidth=box(find("JumpButton")).w();
 resizeControl(0x7a158,true,"JumpButton");
 assert(std::abs(box(find("JumpButton")).w()-jumpWidth*1.15f)<.001f);
 resizeControl(0x7a158,false,"JumpButton");
 assert(std::abs(box(find("JumpButton")).w()-jumpWidth)<.001f);
 // Reset and Cancel discard the full session; no preferences or capture leak.
 startEditor();
 assert(editor->model->boxes()==savedLayout && savedLayout!=defaults);
 action(7);
 assert(editor->model->boxes()==defaults);
 assert(editor->model->tuning().is_default());
 action(9);tick();noEditor();assert(loadTuning().own_x==saved.own_x);assert(loadTuning().scale==saved.scale);
 dismissOptions();tick();startEditor();Box old=editor->model->boxes()[0];send(0,old.cx(),old.cy());
 // Reset followed by Done persists the pristine defaults.
 action(7); action(8); tick(); noEditor(); assert(loadTuning().is_default());
 dismissOptions();
 ControlTuning top;
 top.own_y[0]=-1.f;
 saveTuning(top);
 updateTouch();
 assert(current[0].t>savedLayout[0].t);
 set(pref(kOverlapChat),Variant(uint32_t(1)));
 updateTouch();
 assert(current[0]==savedLayout[0]);
 // Model the original order: a control draws, then chat draws. The render
 // signal must defer the control above chat without drawing it twice.
 Entity* left=find("TouchLeft");
 pos(left->GetParent(),25,160);
 updateTouch();
 auto* controlRenderer=&left->components["OverlayRender"];
 EntityComponent chatRenderer;
 auto drawNormally=app.m_sig_render.connect(0,[&](VariantList* args) {
  drawOverlay(controlRenderer,args);
  drawOverlay(&chatRenderer,args);
 });
 renderOrder.clear();
 VariantList drawArgs;
 drawArgs.Get(0).Set(CL_Vec2f(0,0));
 app.m_sig_render(&drawArgs);
 assert((renderOrder==std::vector<EntityComponent*>{&chatRenderer,controlRenderer}));
 drawNormally.disconnect();
 auto* controlInput=&left->components["TouchHandlerArcade"];
 // Deliberately offset the cached rectangle so a guessed local position misses.
 controlInput->arcadeRect={1200,500,1400,700};
 int chatTouches=0;
 auto chatInput=app.m_sig_input.connect(0,[&](VariantList* args) {
  const unsigned finger=args->Get(2).GetUINT32();
  assert(args->Get(1).GetVector2()==CL_Vec2f(box(left).cx(),box(left).cy()));
  if (!touches[finger].handled) ++chatTouches;
  VariantList localArgs=*args; // Native focus may forward a copied list.
  arcadeInput(controlInput,&localArgs);
 });
 auto chatMove=app.m_sig_input_move.connect(0,[&](VariantList* args) {
  const unsigned finger=args->Get(2).GetUINT32();
  assert(touches[finger].owner==left);
  arcadeInput(controlInput,args);
 });
 const Box overlap=box(left);
 const CL_Vec2f local=vec(left,"pos2d");
 const CL_Vec2f dim=vec(left,"size2d");
 const CL_Vec2f point(overlap.cx(),overlap.cy());
 assert(!contains({local.x,local.y,local.x+dim.x,local.y+dim.y},point));
 const int beforeInput=nativeControlEvents;
 send(0,overlap.cx(),overlap.cy());
 send(2,overlap.cx(),overlap.cy()+5);
 send(1,overlap.cx(),overlap.cy());
 assert(nativeControlEvents==beforeInput+3 && controlInput->activeFinger==-1);
 assert(chatTouches==0 && !overlapOwners[0]);
 chatInput.disconnect();
 chatMove.disconnect();
 set(pref(kOverlapChat),Variant(uint32_t(0)));
 updateTouch();
 assert(current[0].t>savedLayout[0].t);
 assert(loadTuning().own_y==top.own_y);
 set(pref(kEnabled),Variant(uint32_t(0)));
 tick();
 assert(current[0].t>savedLayout[0].t);
 set(pref(kOverlapChat),Variant(uint32_t(1)));
 updateTouch();
 assert(current[0]==savedLayout[0]);
 startEditor();
 app.logic.m_pWorld=nullptr;tick();noEditor();assert(!find("OptionsMenu"));
 delete app.m_pEntityRoot;app.m_pEntityRoot=nullptr;assert(originals.empty());assert(Entity::alive==0);
 assert(!interruptedEditorStep());
 std::remove(weatherStatusPath().c_str());
 assert(rmdir(temp)==0);
 std::cout<<std::hexfloat;
 for(int i=0;i<4;++i)std::cout<<saved.own_x[i]<<","<<saved.own_y[i]<<","<<saved.scale[i]<<"\n";
 std::cout<<"native adapter fixture passed: stock/toggles, stable entities, overlap input, batched connection drag, native dialog and menu chat transitions, Options and editor\n";
}
