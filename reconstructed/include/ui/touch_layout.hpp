// Placement of the four on-screen control buttons (left, right, jump, punch) on the real screen, as pure geometry (no entities): the part of the touch controls that is NOT the original's
// formula. Used by ui::TouchControls::update_positions and by the layout tests.
//
//  1. The ORIGINAL formula (AddTouchControls 0x1d117c + UpdateTouchControlPositions 0x1ce84c, bit-exact in ui/touch_controls.cpp) puts the arrows' TOP edge at
//     min(bar top, screenH - quick-slot bar height) - grab height and gives them the height of a picture that is `arrow width` wide. On a wide, flat screen (2:1 phones) the arrows
//     are taller than quick-slot bar + grab handle, so their lower part (and the jump / punch discs') hangs below the screen edge: analysis/touch_controls_recon.md,
//     "Screen resolution and the layout". The original has the same arithmetic; its player simply drags the inventory handle up. EXTENSION (kKeepControlsOnScreen): the whole group
//     of four is lifted by one common amount until nothing hangs below the screen (and shifted sideways the same way if something hangs out at a side), so the buttons keep their
//     original relative positions (the jump / punch pair stays one step above the arrows).
//     (The discs' TOPs are exactly one iPadMapY(15) step above the arrows' tops in the original too; whether they look level depends on the sizes only, see the recon note.)
//  2. DEV variant only (also the per-button layout of the "Edit controls" editor: ControlTuning::own_x / own_y / scale, ControlEditModel) (kControlTuningEnabled, off in the GT_SERVER_ONLY user build): a tester-set common offset and per-button scales, see ControlTuning.
#pragma once
#include <algorithm>
#include <array>
#include <cmath>

namespace gt::ui {

// NOT original: keep the four buttons fully on the screen (see above). Both variants.
inline constexpr bool kKeepControlsOnScreen = true;
// NOT original (deliberate deviation, user preference): the vertical CENTRES of all four buttons sit on one line (the arrows' centre, i.e. the line the corrected formula gives the arrows).
// The original's formula puts the jump / punch discs' TOP edge one iPadMapY(15) step above the arrows' top (about 21 px at 1080), which only looks level when the pictures have the
// original's relative sizes. Both variants; applied together with kKeepControlsOnScreen (the goldens run without both).
inline constexpr bool kLevelControlCentres = true;

// NOT original: the dev-only "Controls position / size" setting. The user variant (GT_SERVER_ONLY) compiles it out: no menu entry, saved values ignored. (The dev build keeps a switch
// the tests flip to check that the user variant's behaviour is "everything default".)
#ifdef GT_SERVER_ONLY
inline constexpr bool kControlTuningEnabled = false;
inline bool control_tuning_enabled() { return false; }
#else
inline constexpr bool kControlTuningEnabled = true;
inline bool& control_tuning_test_switch() { static bool on = true; return on; }
inline bool control_tuning_enabled() { return control_tuning_test_switch(); }
#endif
struct Box {
    float l = 0, t = 0, r = 0, b = 0;
    float w() const { return r - l; }
    float h() const { return b - t; }
    float cx() const { return (l + r) * 0.5f; }
    float cy() const { return (t + b) * 0.5f; }
    friend bool operator==(const Box&, const Box&) = default;
};

inline constexpr int kLeft = 0, kRight = 1, kJump = 2, kPunch = 3;   // index of a button in the arrays below
using Boxes = std::array<Box, 4>;

inline constexpr float kScaleMin = 0.5f, kScaleMax = 2.0f;   // of the corrected default size
inline constexpr float kOffsetStep = 0.01f;                 // of the screen height / width
inline constexpr float kScaleStep = 0.05f;

// The tester's settings (App variables, save.dat): offsets are fractions of the screen (so they survive a resolution change), scales are factors of the default size.
struct ControlTuning {
    float off_x = 0.0f, off_y = 0.0f;           // + right / + down
    float scale_all = 1.0f;                     // the shared scale
    std::array<float, 4> scale{1, 1, 1, 1};     // per button, multiplied with the shared one
    int selected = 0;                           // the menu's pick: 0 = All, 1 .. 4 = left, right, jump, punch (menu state, not a layout input)
    // The layout editor's result: an offset PER BUTTON (fractions of the screen, + right / + down, on top of the group offset above; ctrlOffXL.. / ctrlOffYL.. in save.dat). The editor folds the
    // legacy group offset / shared scale into these and the per-button scales when it saves, so old saved values are only ever the starting point.
    std::array<float, 4> own_x{0, 0, 0, 0}, own_y{0, 0, 0, 0};
    bool is_default() const {
        return off_x == 0.0f && off_y == 0.0f && scale_all == 1.0f && scale == std::array<float, 4>{1, 1, 1, 1} && own_x == std::array<float, 4>{0, 0, 0, 0} && own_y == std::array<float, 4>{0, 0, 0, 0};
    }
};

// Every App variable (save.dat) of the control setting: the legacy group values (ctrlOffX / ctrlOffY / ctrlScale), the per-button scales and offsets, the legacy menu pick
inline constexpr const char* kControlVarNames[] = {"ctrlOffX", "ctrlOffY", "ctrlScale", "ctrlScaleL", "ctrlScaleR", "ctrlScaleJ", "ctrlScaleP", "ctrlSel",
                                                   "ctrlOffXL", "ctrlOffXR", "ctrlOffXJ", "ctrlOffXP", "ctrlOffYL", "ctrlOffYR", "ctrlOffYJ", "ctrlOffYP",
                                                   "ctrlStyle"};   // (the dev "Buttons: Legacy / Modern" look, ui/control_style.hpp)

inline float clamp_scale(float s) { return s < kScaleMin ? kScaleMin : s > kScaleMax ? kScaleMax : s; }
// the factor that is really applied to button `i`: shared x own, kept inside the allowed range
inline float effective_scale(const ControlTuning& t, int i) { return clamp_scale(clamp_scale(t.scale_all) * clamp_scale(t.scale[static_cast<std::size_t>(i)])); }

inline Box bounds(const Boxes& b) {
    Box o = b[0];
    for (const Box& x : b) { o.l = std::min(o.l, x.l); o.t = std::min(o.t, x.t); o.r = std::max(o.r, x.r); o.b = std::max(o.b, x.b); }
    return o;
}
inline Box moved(Box b, float dx, float dy) { return {b.l + dx, b.t + dy, b.r + dx, b.b + dy}; }

// The shift (dx, dy) that brings the group's bounding box inside [0, W] x [0, H] by the smallest move; a group bigger than the screen is aligned to the top left.
inline void fit_shift(const Boxes& b, float W, float H, float& dx, float& dy) {
    const Box g = bounds(b);
    dx = 0.0f; dy = 0.0f;
    if (g.r > W) dx = W - g.r;
    if (g.b > H) dy = H - g.b;
    if (g.l + dx < 0.0f) dx = -g.l;
    if (g.t + dy < 0.0f) dy = -g.t;
}

// How far the group may be moved from where it is: [lo, hi] per axis (lo <= 0 <= hi when it fits on the screen)
inline void offset_range(const Boxes& b, float W, float H, float& lo_x, float& hi_x, float& lo_y, float& hi_y) {
    const Box g = bounds(b);
    lo_x = -g.l; hi_x = W - g.r; lo_y = -g.t; hi_y = H - g.b;
    if (lo_x > hi_x) lo_x = hi_x = 0.0f;
    if (lo_y > hi_y) lo_y = hi_y = 0.0f;
    if (lo_x > 0.0f) lo_x = 0.0f;
    if (hi_x < 0.0f) hi_x = 0.0f;
    if (lo_y > 0.0f) lo_y = 0.0f;
    if (hi_y < 0.0f) hi_y = 0.0f;
}

// The corrected default: the original's boxes (`orig`), lifted / shifted as ONE group until they are on the screen.
inline Boxes corrected_default(const Boxes& orig, float W, float H) {
    if (!kKeepControlsOnScreen) return orig;
    float dx, dy;
    fit_shift(orig, W, H, dx, dy);
    Boxes o = orig;
    for (Box& x : o) x = moved(x, dx, dy);
    if (kLevelControlCentres) {
        // the line = the left arrow's centre (where the corrected formula puts the arrows); the other three move vertically onto it (x untouched, sizes untouched)
        const float line = o[kLeft].cy();
        for (std::size_t i = 1; i < 4; ++i) o[i] = moved(o[i], 0.0f, line - o[i].cy());
        fit_shift(o, W, H, dx, dy);   // (only when a disc that is taller than the arrows now hangs out: the whole group is lifted, the centres stay level)
        for (Box& x : o) x = moved(x, dx, dy);
    }
    return o;
}

// The scaled boxes (each around its own centre) before any offset: the tuning's size step. Without tuning they are the corrected default.
inline Boxes scaled_boxes(const Boxes& def, const ControlTuning& t) {
    Boxes o = def;
    for (int i = 0; i < 4; ++i) {
        const float s = effective_scale(t, i);
        const Box& d = def[static_cast<std::size_t>(i)];
        const float hw = d.w() * s * 0.5f, hh = d.h() * s * 0.5f;
        o[static_cast<std::size_t>(i)] = {d.cx() - hw, d.cy() - hh, d.cx() + hw, d.cy() + hh};
    }
    return o;
}

// The group offset (pixels) that is really applied: the stored fractions clamped so that the (scaled) group stays on the screen.
inline void group_offset(const Boxes& sc, const ControlTuning& t, float W, float H, float& dx, float& dy) {
    float lx, hx, ly, hy;
    offset_range(sc, W, H, lx, hx, ly, hy);
    dx = std::clamp(t.off_x * W, lx, hx);
    dy = std::clamp(t.off_y * H, ly, hy);
}

// Clamps the stored offset fractions so that the (scaled) group stays on the screen when it is moved by them, and every button's own offset so that it stays on the screen too.
inline void clamp_offsets(ControlTuning& t, const Boxes& def, float W, float H) {
    const Boxes sc = scaled_boxes(def, t);
    float lx, hx, ly, hy;
    offset_range(sc, W, H, lx, hx, ly, hy);
    t.off_x = std::clamp(t.off_x, W > 0 ? lx / W : 0.0f, W > 0 ? hx / W : 0.0f);
    t.off_y = std::clamp(t.off_y, H > 0 ? ly / H : 0.0f, H > 0 ? hy / H : 0.0f);
    float gx, gy;
    group_offset(sc, t, W, H, gx, gy);
    for (std::size_t i = 0; i < 4; ++i) {
        const Box b = moved(sc[i], gx, gy);
        const float xlo = -b.l, xhi = W - b.r, ylo = -b.t, yhi = H - b.b;
        if (W > 0 && xlo <= xhi) t.own_x[i] = std::clamp(t.own_x[i], std::min(xlo, 0.0f) / W, std::max(xhi, 0.0f) / W);
        if (H > 0 && ylo <= yhi) t.own_y[i] = std::clamp(t.own_y[i], std::min(ylo, 0.0f) / H, std::max(yhi, 0.0f) / H);
    }
}

// The final boxes: corrected default -> scales -> group offset (clamped as a group) + each button's own offset -> every button individually kept on the screen (only a scaled or
// individually moved button can still hang out).
inline Boxes place_controls(const Boxes& orig, const ControlTuning& t, bool tuning, float W, float H) {
    const Boxes def = corrected_default(orig, W, H);
    if (!tuning || !control_tuning_enabled() || t.is_default()) return def;
    Boxes sc = scaled_boxes(def, t);
    float dx, dy;
    group_offset(sc, t, W, H, dx, dy);
    for (std::size_t i = 0; i < 4; ++i) {
        Box& x = sc[i];
        x = moved(x, dx + t.own_x[i] * W, dy + t.own_y[i] * H);
        float ex = 0.0f, ey = 0.0f;
        if (x.r > W) ex = W - x.r;
        if (x.b > H) ey = H - x.b;
        if (x.l + ex < 0.0f) ex = -x.l;
        if (x.t + ey < 0.0f) ey = -x.t;
        x = moved(x, ex, ey);
    }
    return sc;
}

// ---------------------------------------------------------------------------------------------------------------------------------------- keeping clear of the log, the chat bar and the inventory
// NOT original as code (both variants): an EFFECTIVE vertical shift of the whole group on top of the saved layout (the saved preference is never changed). The ORIGINAL keeps the buttons
// clear by construction: they sit above the inventory bar (UpdateTouchControlPositions), the log's grab bar pushes the inventory panel down (OnLogGrabBarChanged) and the inventory pushes
// the log up (OnInventoryGrabMove), and the chat input bar is a part of the log box; the buttons never move by themselves. With the dev editor's offsets (or the keep-on-screen lift on
// a flat screen) a button can land on those, so the group is moved:
//   * `keep_above`: rectangles the buttons must stay ABOVE (the inventory panel, the quick-slot bar): a button that overlaps one horizontally must end with its bottom edge at or above its top;
//   * `keep_below`: rectangles the buttons must stay BELOW (the chat log box, the chat input bar): a button that overlaps one horizontally must end with its top edge at or below its bottom.
// Buttons in one saved row move together, rows are independent (avoid_shifts below). PRIORITY when both cannot be satisfied: the screen and the inventory / quick-slot area win (never off screen, never over the
// inventory), the log / chat is cleared as far as that room allows.
struct AvoidRects {
    std::array<Box, 8> above{}, below{};
    int n_above = 0, n_below = 0;
    void add_above(const Box& b) { if (n_above < 8) above[static_cast<std::size_t>(n_above++)] = b; }
    void add_below(const Box& b) { if (n_below < 8) below[static_cast<std::size_t>(n_below++)] = b; }
};
inline bool h_overlap(const Box& a, const Box& o) { return a.l < o.r && a.r > o.l; }
namespace avoid_detail {
// the free room (px, may be negative) a set of buttons (indices in m[0..n)) has to move DOWN by `s` more before it touches the screen bottom / an "above" rectangle
inline float down_room(const Boxes& b, const AvoidRects& r, const int* m, int n, float s, float H, float gap) {
    float room = 1e9f;
    for (int j = 0; j < n; ++j) {
        const Box& x = b[static_cast<std::size_t>(m[j])];
        room = std::min(room, H - (x.b + s));
        for (int k = 0; k < r.n_above; ++k) {
            const Box& o = r.above[static_cast<std::size_t>(k)];
            if (h_overlap(x, o)) room = std::min(room, o.t - gap - (x.b + s));
        }
    }
    return room;
}
// the same going UP (screen top / a "below" rectangle)
inline float up_room(const Boxes& b, const AvoidRects& r, const int* m, int n, float s, float gap) {
    float room = 1e9f;
    for (int j = 0; j < n; ++j) {
        const Box& x = b[static_cast<std::size_t>(m[j])];
        room = std::min(room, x.t + s);
        for (int k = 0; k < r.n_below; ++k) {
            const Box& o = r.below[static_cast<std::size_t>(k)];
            if (h_overlap(x, o)) room = std::min(room, (x.t + s) - (o.b + gap));
        }
    }
    return room;
}
}  // namespace avoid_detail

// the shift of ONE group of buttons (indices m[0..n)), moved together: lift above an overlapped inventory / quick-slot bar (wins), else push below an overlapped log / chat bar as far as the
// room under it allows, never off the screen
inline float avoid_shift_group(const Boxes& b, const AvoidRects& r, const int* m, int n, float H, float gap) {
    float top = 1e9f;
    for (int j = 0; j < n; ++j) top = std::min(top, b[static_cast<std::size_t>(m[j])].t);
    const float room = avoid_detail::down_room(b, r, m, n, 0.0f, H, gap);
    if (room < 0.0f) return std::max(room, -top);
    float need = 0.0f;
    for (int j = 0; j < n; ++j) {
        const Box& x = b[static_cast<std::size_t>(m[j])];
        for (int k = 0; k < r.n_below; ++k) {
            const Box& o = r.below[static_cast<std::size_t>(k)];
            if (h_overlap(x, o)) need = std::max(need, o.b + gap - x.t);
        }
    }
    return std::clamp(need, 0.0f, std::max(room, 0.0f));
}
// all four buttons as ONE group (the group-level rule of the first version; kept for the tests)
inline float avoid_shift_y(const Boxes& b, const AvoidRects& r, float H, float gap) {
    const int all[4] = {0, 1, 2, 3};
    return avoid_shift_group(b, r, all, 4, H, gap);
}

// PER BUTTON (independent vertical shifts), what the touch controls use. Rules:
//  1. buttons whose SAVED rects lie in one horizontal band (vertical overlap of at least half the smaller height; transitively) form a row and move together, so the default layout (arrows
//     in one row, jump / punch in another) moves exactly as before; buttons that were put in different bands (the dev editor) are independent, so one can be pushed DOWN under the log
//     while another is pushed UP over the inventory;
//  2. each row is shifted by avoid_shift_group from only the obstacles that overlap its buttons horizontally (below the log / chat bar, above the inventory / quick slots, on screen). PRIORITY
//     when the free band between the two is smaller than the row: the inventory / quick-slot area and the screen win (a row is never drawn over them), the log is cleared as far as the room allows;
//  3. two rows that overlap horizontally and were apart in the saved layout must not touch after shifting: the lower one (by saved centre) is pushed further down, what does not fit is taken
//     by pushing the upper one further up, always within the limits of rule 2 (x is never changed). Pairs the user saved on top of each other are left alone.
inline std::array<float, 4> avoid_shifts(const Boxes& b, const AvoidRects& r, float H, float gap) {
    std::array<float, 4> s{};
    int root[4] = {0, 1, 2, 3};
    auto find = [&](int i) { while (root[i] != i) i = root[i]; return i; };
    for (int i = 0; i < 4; ++i)
        for (int j = i + 1; j < 4; ++j) {
            const Box &x = b[static_cast<std::size_t>(i)], &y = b[static_cast<std::size_t>(j)];
            const float ov = std::min(x.b, y.b) - std::max(x.t, y.t);
            if (ov >= 0.5f * std::min(x.h(), y.h())) root[find(i)] = find(j);
        }
    int rows[4][4];
    int rn[4] = {0, 0, 0, 0}, nrows = 0, rid[4];
    int rep[4];
    for (int i = 0; i < 4; ++i) {
        const int f = find(i);
        int k = -1;
        for (int q = 0; q < nrows; ++q) if (rep[q] == f) k = q;
        if (k < 0) { k = nrows++; rep[k] = f; }
        rows[k][rn[k]++] = i;
        rid[i] = k;
    }
    float rs[4] = {0, 0, 0, 0}, cy[4] = {0, 0, 0, 0};
    for (int q = 0; q < nrows; ++q) {
        rs[q] = avoid_shift_group(b, r, rows[q], rn[q], H, gap);
        for (int j = 0; j < rn[q]; ++j) cy[q] += b[static_cast<std::size_t>(rows[q][j])].cy() / static_cast<float>(rn[q]);
    }
    for (int pass = 0; pass < 4; ++pass)
        for (int a = 0; a < nrows; ++a)
            for (int c = 0; c < nrows; ++c) {
                if (a == c || !(cy[a] < cy[c])) continue;   // a = the upper row, c = the lower one
                float ov = 0.0f;
                for (int i = 0; i < rn[a]; ++i)
                    for (int j = 0; j < rn[c]; ++j) {
                        const Box &x = b[static_cast<std::size_t>(rows[a][i])], &y = b[static_cast<std::size_t>(rows[c][j])];
                        if (!h_overlap(x, y) || (x.b > y.t && x.t < y.b)) continue;   // apart horizontally, or saved on top of each other
                        ov = std::max(ov, (x.b + rs[a]) - (y.t + rs[c]));
                    }
                if (ov <= 0.0f) continue;
                const float push = std::min(ov, std::max(0.0f, avoid_detail::down_room(b, r, rows[c], rn[c], rs[c], H, gap)));
                rs[c] += push;
                const float rest = ov - push;
                if (rest > 0.0f) rs[a] -= std::min(rest, std::max(0.0f, avoid_detail::up_room(b, r, rows[a], rn[a], rs[a], gap)));
            }
    for (int i = 0; i < 4; ++i) s[static_cast<std::size_t>(i)] = rs[rid[i]];
    return s;
}

// ---------------------------------------------------------------------------------------------------------------------------------------- the layout editor's model (DEV only)
// The geometry of "Edit controls" without any entity: which buttons are selected, the boxes while a finger drags, the limits. The UI (ui/control_editor.*) only turns touches into calls.
//   * moving: every selected button moves by the SAME delta (the group keeps its relative positions); the delta is limited so that the group's bounding box stays on the screen.
//   * resizing: every selected button scales by the SAME factor around its OWN centre (one selected = only that one); the factor is limited so that every selected button stays within
//     50 % .. 200 % of its default size and no bigger than the screen; a button that would hang out is pushed back in.
//   * the result is a ControlTuning with one offset and one scale per button (tuning()).
class ControlEditModel {
public:
    ControlEditModel(const Boxes& def, const Boxes& start, float W, float H) : W_(W), H_(H) {
        std::copy(def.begin(), def.end(), def_.begin());
        std::copy(start.begin(), start.end(), cur_.begin());
        snap_ = cur_;
        for (int i = 0; i < 4; ++i) kind_[i] = i;
    }
    static constexpr int max_buttons = 12;
    Boxes boxes() const { return {{cur_[0], cur_[1], cur_[2], cur_[3]}}; }
    Boxes default_boxes() const { return {{def_[0], def_[1], def_[2], def_[3]}}; }
    const Box& button_box(int i) const { return cur_[idx(i)]; }
    float button_scale(int i) const {
        return def_[idx(i)].w() > 0 ? clamp_scale(cur_[idx(i)].w() / def_[idx(i)].w()) : 1.f;
    }
    int count() const { return count_; }
    int kind(int i) const { return kind_[idx(i)]; }

    int target(int i) const { return target_[idx(i)]; }
    void set_target(int i, int target) { target_[idx(i)] = target; }

    bool add(int kind, Box def, Box at, int target = 0) {
        if (count_ == max_buttons) return false;
        def_[idx(count_)] = def;
        cur_[idx(count_)] = snap_[idx(count_)] = at;
        kind_[idx(count_)] = kind;
        target_[idx(count_++)] = target;
        return true;
    }
    void remove(int i) {
        if (i < 4 || i >= count_) return;
        for (int next = i + 1; next < count_; ++next) {
            def_[idx(next - 1)] = def_[idx(next)];
            cur_[idx(next - 1)] = cur_[idx(next)];
            kind_[idx(next - 1)] = kind_[idx(next)];
            target_[idx(next - 1)] = target_[idx(next)];
        }
        --count_;
        const unsigned before = (1u << i) - 1u;
        sel_ = (sel_ & before) | ((sel_ >> 1) & ~before);
        snap_ = cur_;
    }

    unsigned selection() const { return sel_; }
    unsigned kind_mask(int kind) const {
        unsigned mask = 0;
        for (int i = 0; i < count_; ++i)
            if (kind_[idx(i)] == kind) mask |= 1u << i;
        return mask;
    }
    bool selected(int i) const { return (sel_ >> i) & 1u; }
    int selected_count() const { int n = 0; for (int i = 0; i < count_; ++i) n += selected(i) ? 1 : 0; return n; }
    void set_selection(unsigned mask) { sel_ = mask & ((1u << count_) - 1u); }
    void toggle(int i) { sel_ ^= 1u << i; }
    void select_only(int i) { sel_ = 1u << i; }
    void select_all() { set_selection(~0u); }
    void select_none() { sel_ = 0; }

    // a gesture: begin (snapshot), then any number of move_to / resize_to with the TOTAL change since the begin
    void begin_gesture() { snap_ = cur_; }
    // returns the delta that was really applied
    void move_to(float dx, float dy, float* applied_dx = nullptr, float* applied_dy = nullptr) {
        cur_ = snap_;
        float lo = 1e9f, hi = -1e9f, top = 1e9f, bot = -1e9f;
        bool any = false;
        for (int i = 0; i < count_; ++i) if (selected(i)) { any = true; lo = std::min(lo, snap_[idx(i)].l); hi = std::max(hi, snap_[idx(i)].r); top = std::min(top, snap_[idx(i)].t); bot = std::max(bot, snap_[idx(i)].b); }
        if (any) {
            dx = std::clamp(dx, std::min(-lo, 0.0f), std::max(W_ - hi, 0.0f));
            dy = std::clamp(dy, std::min(-top, 0.0f), std::max(H_ - bot, 0.0f));
            for (int i = 0; i < count_; ++i) if (selected(i)) cur_[idx(i)] = moved(snap_[idx(i)], dx, dy);
        } else { dx = dy = 0.0f; }
        if (applied_dx) *applied_dx = dx;
        if (applied_dy) *applied_dy = dy;
    }
    // returns the factor that was really applied
    float resize_to(float factor) {
        cur_ = snap_;
        float fmin = 0.0f, fmax = 1e9f;
        bool any = false;
        for (int i = 0; i < count_; ++i) {
            if (!selected(i)) continue;
            any = true;
            const Box& s = snap_[idx(i)];
            const float dw = def_[idx(i)].w();
            const float sc = dw > 0.0f ? s.w() / dw : 1.0f;
            fmin = std::max(fmin, kScaleMin / sc);
            fmax = std::min(fmax, kScaleMax / sc);
            if (s.w() > 0.0f) fmax = std::min(fmax, W_ / s.w());
            if (s.h() > 0.0f) fmax = std::min(fmax, H_ / s.h());
        }
        if (!any) return 1.0f;
        factor = fmin <= fmax ? std::clamp(factor, fmin, fmax) : fmin;
        for (int i = 0; i < count_; ++i) {
            if (!selected(i)) continue;
            const Box& s = snap_[idx(i)];
            const float hw = s.w() * factor * 0.5f, hh = s.h() * factor * 0.5f;
            Box b{s.cx() - hw, s.cy() - hh, s.cx() + hw, s.cy() + hh};
            float ex = 0.0f, ey = 0.0f;
            if (b.r > W_) ex = W_ - b.r;
            if (b.b > H_) ey = H_ - b.b;
            if (b.l + ex < 0.0f) ex = -b.l;
            if (b.t + ey < 0.0f) ey = -b.t;
            cur_[idx(i)] = moved(b, ex, ey);
        }
        return factor;
    }
    void reset() { cur_ = def_; snap_ = def_; count_ = 4; set_selection(sel_); }

    // "Match": the lowest-numbered selected button is the reference (it does not move); every OTHER button moves vertically so that its centre has the reference's centre y (x and sizes
    // unchanged). A button that cannot reach it without leaving the screen is moved as far as it can (clamped); the others stay matched. Returns the reference (-1 = nothing selected,
    // nothing done). Part of the editor session like any move (Cancel drops it, Reset restores the default).
    int match_y() {
        int ref = -1;
        for (int i = 0; i < count_ && ref < 0; ++i) if (selected(i)) ref = i;
        if (ref < 0) return -1;
        const float line = cur_[idx(ref)].cy();
        for (int i = 0; i < count_; ++i) {
            if (i == ref || ((i >= 4 || ref >= 4) && !selected(i))) continue;
            const Box& b = cur_[idx(i)];
            const float dy = std::clamp(line - b.cy(), std::min(-b.t, 0.0f), std::max(H_ - b.b, 0.0f));
            cur_[idx(i)] = moved(b, 0.0f, dy);
        }
        snap_ = cur_;
        return ref;
    }

    // "Match size": the lowest-numbered selected button is the reference (it does not change); every OTHER button gets the reference's drawn size, scaled around its own centre (the
    // pictures keep their aspect ratio, so one number per button decides). THE RULE: a button of the same kind (arrow with arrow: left / right, disc with disc: jump / punch) takes the
    // reference's WIDTH (for the arrows that makes width and height identical; the two discs differ by 1-2 px in height); a button of the other kind (arrow vs disc, whose aspect ratios
    // differ) takes the reference's HEIGHT, so the row of buttons has one common height. The factor is limited like a resize (50 % .. 200 % of the button's default size, no bigger
    // than the screen) and the button is pushed back onto the screen if it would hang out. Returns the reference (-1 = nothing selected, nothing done). Part of the editor session.
    int match_size() {
        int ref = -1;
        for (int i = 0; i < count_ && ref < 0; ++i) if (selected(i)) ref = i;
        if (ref < 0) return -1;
        const Box r = cur_[idx(ref)];
        for (int i = 0; i < count_; ++i) {
            if (i == ref || ((i >= 4 || ref >= 4) && !selected(i))) continue;
            const Box b = cur_[idx(i)];
            if (!(b.w() > 0.0f) || !(b.h() > 0.0f)) continue;
            const bool same_kind = (kind(i) < 2) == (kind(ref) < 2);
            float f = same_kind ? r.w() / b.w() : r.h() / b.h();
            const float dw = def_[idx(i)].w();
            const float sc = dw > 0.0f ? b.w() / dw : 1.0f;
            f = std::clamp(f, kScaleMin / sc, kScaleMax / sc);
            f = std::min({f, W_ / b.w(), H_ / b.h()});
            const float hw = b.w() * f * 0.5f, hh = b.h() * f * 0.5f;
            Box n{b.cx() - hw, b.cy() - hh, b.cx() + hw, b.cy() + hh};
            float ex = 0.0f, ey = 0.0f;
            if (n.r > W_) ex = W_ - n.r;
            if (n.b > H_) ey = H_ - n.b;
            if (n.l + ex < 0.0f) ex = -n.l;
            if (n.t + ey < 0.0f) ey = -n.t;
            cur_[idx(i)] = moved(n, ex, ey);
        }
        snap_ = cur_;
        return ref;
    }

    // the per-button settings that reproduce boxes() (group offset 0, shared scale 1)
    ControlTuning tuning() const {
        ControlTuning t;
        for (std::size_t i = 0; i < 4; ++i) {
            const float dw = def_[i].w();
            t.scale[i] = clamp_scale(dw > 0.0f ? cur_[i].w() / dw : 1.0f);
            t.own_x[i] = W_ > 0.0f ? (cur_[i].cx() - def_[i].cx()) / W_ : 0.0f;
            t.own_y[i] = H_ > 0.0f ? (cur_[i].cy() - def_[i].cy()) / H_ : 0.0f;
            // (values that differ from the default by float noise only are the default)
            if (std::abs(t.scale[i] - 1.0f) < 1e-3f) t.scale[i] = 1.0f;
            if (std::abs(t.own_x[i]) < 2e-5f) t.own_x[i] = 0.0f;
            if (std::abs(t.own_y[i]) < 2e-5f) t.own_y[i] = 0.0f;
        }
        return t;
    }

private:
    static std::size_t idx(int i) { return static_cast<std::size_t>(i); }
    std::array<Box, max_buttons> def_{}, cur_{}, snap_{};
    std::array<int, max_buttons> kind_{}, target_{};
    int count_ = 4;
    float W_, H_;
    unsigned sel_ = 0;
};

}  // namespace gt::ui
