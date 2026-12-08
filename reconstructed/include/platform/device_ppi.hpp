// GetDevicePixelsPerInchDiagonal 0xd3150 (Ghidra vaddr; file 0xc3150) of the ORIGINAL libgrowtopia.so, as a pure function of the screen size.
//
// CONFIRMED by disassembly (analysis/touch_controls_recon.md, "Screen resolution and the layout"): the original does NOT ask the system for the display density. After a cache check
// (a static int: once non-zero it is returned unchanged) and a check of g_deviceDiagonalSizeInInches (a float that only SetDeviceSizeDiagonalInInches 0xd2a9c writes; the function has
// no caller in the 1.93 library, so it stays 0 = unused) it walks a table of well-known screen sizes: the LAST matching entry wins. Everything else is 163 on desktop, and
// on a non-desktop device 445 (0x1bd) when GetScreenSizeXf() >= 1920.0, else 163 (0xa3).
//
// Everything in the HUD layout that depends on "ppi" (GetDeviceScaleFactor, IsTabletSize, IsLargeResScreenOnTinyDevice, the grab-bar scale, GetBestWorldZoomForThisScreenSize) therefore
// sees THIS number on the original, not the Android density (a 2400 x 1080 phone with density 420 is 445 for the original; a 1600 x 720 phone with density 320 is 163, i.e. "tablet").
#pragma once

namespace gt {

inline int original_device_ppi(int x, int y, bool desktop) {
    auto is = [&](int w, int h) { return x == w && y == h; };
    int ppi = 0;
    if (is(640, 960) || is(960, 640) || is(1136, 640) || is(640, 1136)) ppi = 326;            // 0x146 (iPhone 4 / 5 retina)
    if (is(1024, 768) || is(768, 1024)) ppi = 132;                                            // 0x84
    if (is(2048, 1536) || is(1536, 2048)) ppi = 264;                                          // 0x108
    if (is(320, 480) || is(480, 320)) ppi = 163;                                              // 0xa3
    if (is(1280, 800) || is(800, 1280)) ppi = 149;                                            // 0x95
    if (x == 854 || y == 480) ppi = 265;                                                      // 0x109 (checks X == 0x356 or Y == 480, not both)
    if (x == 800 || y == 480) ppi = 235;                                                      // 0xeb (X == 800 or Y == 480)
    if (is(1024, 600) || is(600, 1024)) ppi = 169;                                            // 0xa9
    if (is(1920, 1200) || is(1200, 1920) || is(1920, 1104) || is(1104, 1920)) ppi = 273;      // 0x111
    if (is(1280, 720)) ppi = 326;                                                             // 0x146
    if (is(1280, 800) || is(800, 1280)) ppi = 216;                                            // 0xd8 (overrides the 149 above)
    if (is(1794, 1080) || is(1080, 1794)) ppi = 445;                                          // 0x1bd
    if (is(1920, 1080) || is(1080, 1920)) {                                                   // c3434: desktop falls through to the default, a device returns 445 at once
        if (!desktop) return 445;
    }
    if (ppi != 0) return ppi;
    if (desktop) return 163;
    return x >= 1920 ? 445 : 163;
}

}  // namespace gt
