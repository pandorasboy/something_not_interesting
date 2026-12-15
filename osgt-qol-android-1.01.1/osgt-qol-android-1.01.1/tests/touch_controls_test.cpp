#include "patch/user/build_target.hpp"
#include "patch/user/build_brick_art.hpp"
#include "ui/touch_layout.hpp"
#include <cassert>
#include <limits>

using namespace gt::ui;

int main() {
    const Boxes stock{{{10,80,30,100},{40,80,60,100},{140,80,160,100},{170,80,190,100}}};
    ControlEditModel editor(stock,stock,200,120);
    assert(editor.count()==4 && editor.tuning().is_default());
    assert(editor.kind_mask(4)==0);

    assert(editor.add(kPunch,stock[kPunch],{170,50,190,70}));
    assert(editor.add(4,stock[kPunch],{140,50,160,70},-2));
    assert(editor.add(4,stock[kPunch],{110,50,130,70},1));
    assert(editor.kind_mask(4)==((1u<<5)|(1u<<6)));
    editor.select_only(4);
    editor.begin_gesture();
    editor.move_to(-20,-10);
    assert((editor.button_box(4)==Box{150,40,170,60}));
    assert(editor.boxes()==stock);
    assert((editor.button_box(5)==Box{140,50,160,70}));
    editor.begin_gesture();
    assert(editor.resize_to(1.5f)==1.5f);
    assert(editor.button_scale(4)==1.5f && editor.tuning().is_default());

    editor.select_only(6);
    editor.set_target(6,2);
    editor.remove(5);
    assert(editor.count()==6 && editor.selected(5) && editor.target(5)==2);
    assert(editor.kind_mask(4)==(1u<<5));
    assert(editor.target(4)==0 && editor.kind(4)==kPunch);
    editor.select_all();
    assert(editor.selected_count()==6);
    editor.reset();
    assert(editor.count()==4 && editor.selected_count()==4 && editor.boxes()==stock);

    using namespace browser_ui;
    assert(buildOpacity(.45f,false)==.45f);
    assert(buildOpacity(.45f,true)>.45f);
    assert(buildOpacity(1.f,true)<=.78f && buildOpacity(1.f,false)<buildOpacity(1.f,true));

    // The texture has real alpha coverage at its edge, including when enlarged.
    const BuildPalette stockColors{0x9ec8eaffu,0x405e8cffu};
    const auto art=makeBuildTexture(stockColors);
    assert(textureWord(art.data()+8)==256 && textureWord(art.data()+12)==256);
    bool sawSoftEdge=false;
    for (size_t i=kTextureHeaderSize+3;i<art.size();i+=4)
        sawSoftEdge|=art[i]>0 && art[i]<255;
    assert(sawSoftEdge);
    const auto sampled=stockBuildPalette(art.data(),art.size());
    assert(sampled.fill==stockColors.fill && sampled.ink==stockColors.ink);
    assert(stockBuildPalette(art.data(),art.size()-1).fill==BuildPalette{}.fill);

    browser_ui::BuildTile tile{};
    browser_ui::BuildTileGate heldBuild;
    assert(heldBuild.enter({4,4}));
    for (int frame=0;frame<60;++frame) assert(!heldBuild.enter({4,4}));
    assert(heldBuild.enter({5,4}));
    assert(!heldBuild.enter({5,4}));
    assert(heldBuild.enter({4,4}));
    assert(!heldBuild.enter({4,4}));
    assert(heldBuild.enter({4,3}));
    assert(!heldBuild.enter({4,3}));
    heldBuild.reset();
    assert(heldBuild.enter({4,3}));
    assert(!heldBuild.enter({4,3}));
    for (int offset=-2;offset<=2;++offset) {
        assert(browser_ui::buildTarget(135,130,20,30,offset,10,10,tile));
        assert(tile.x==4+offset && tile.y==4);
        assert(browser_ui::buildTileCenter(tile.x)==(4+offset)*32+16);
    }
    assert(!browser_ui::buildTarget(2,130,20,30,-1,10,10,tile));
    assert(!browser_ui::buildTarget(290,130,20,30,1,10,10,tile));
    assert(!browser_ui::buildTarget(2,130,20,std::numeric_limits<float>::quiet_NaN(),0,10,10,tile));
}
