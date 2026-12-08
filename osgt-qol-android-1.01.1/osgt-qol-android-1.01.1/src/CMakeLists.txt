set(SOURCES
    main.cpp
    game/events.cpp
    game/music_preview_android.cpp
    game/game.cpp
    game/options.cpp
    game/signatures.cpp
    game/weathermanager.cpp
    game/imported_weather.cpp
    game/preview_texture.cpp
    game/local_wardrobe.cpp
    game/struct/entity.cpp
    game/struct/entityutils.cpp
    game/struct/miscutils.cpp
    game/struct/renderutils.cpp
    game/struct/resourceutils.cpp
    game/struct/variant.cpp
    game/struct/variantdb.cpp
    game/struct/graphics/background.cpp
    game/struct/graphics/background_blood.cpp
    game/struct/graphics/background_clouds.cpp
    game/struct/graphics/background_default.cpp
    game/struct/graphics/surface.cpp
    patch/patch.cpp
    utils/utils.cpp
)

set(SOURCES_USER_PATCHES
    patch/user/browser_ui.cpp
    patch/user/chat.cpp
    patch/user/framerate.cpp
    patch/user/misc.cpp
    patch/user/net.cpp
    patch/user/render.cpp
    patch/user/playmodoverlay.cpp
)

set(SOURCES_CORE_PATCHES
    patch/core/about.cpp
    patch/core/cache.cpp
    patch/core/integrity.cpp
    patch/core/version.cpp
)
add_library(${PROJECT_NAME} SHARED
    ${SOURCES}
    ${SOURCES_CORE_PATCHES}
    ${SOURCES_USER_PATCHES}
)

set(OSGT_QOL_WEATHER_APK "" CACHE FILEPATH "Matching newer base.apk for optional preview textures")
if(OSGT_QOL_WEATHER_APK)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    set(WEATHER_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/game/imported_weather.cpp")
    set(CLOTHING_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/game/imported_preview_catalog.hpp")
    set(PREVIEW_BUNDLER "${CMAKE_CURRENT_SOURCE_DIR}/../tools/bundle_preview_textures.py")
    set(PREVIEW_BUNDLE "${CMAKE_CURRENT_BINARY_DIR}/bundled_previews.cpp")
    add_custom_command(
        OUTPUT "${PREVIEW_BUNDLE}"
        COMMAND "${Python3_EXECUTABLE}" "${PREVIEW_BUNDLER}" "${OSGT_QOL_WEATHER_APK}" "${WEATHER_SOURCE}" "${CLOTHING_SOURCE}" "${PREVIEW_BUNDLE}"
        DEPENDS "${PREVIEW_BUNDLER}" "${CMAKE_CURRENT_SOURCE_DIR}/../tools/compile_item_renderers.py" "${WEATHER_SOURCE}" "${CLOTHING_SOURCE}" "${OSGT_QOL_WEATHER_APK}"
        VERBATIM
    )
    target_sources(${PROJECT_NAME} PRIVATE "${PREVIEW_BUNDLE}")
    target_compile_definitions(${PROJECT_NAME} PRIVATE OSGT_QOL_BUNDLED_WEATHER)
endif()

# Only strip in Release builds
if(NOT DEVELOPMENT_BUILD STREQUAL "ON")
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_STRIP} --strip-unneeded $<TARGET_FILE:${PROJECT_NAME}>
        COMMENT "Stripped symbols"
    )
endif()

# Find Android log library
find_library(
    log-lib
    log
)
set_target_properties(${PROJECT_NAME} PROPERTIES
    OUTPUT_NAME "osgtqol"
    SUFFIX ".so"
)
set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS "")

# Display version format for visual elements
if (PROJECT_VERSION_PATCH EQUAL 0)
    set(PROJECT_DISPLAY_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}")
else()
    set(PROJECT_DISPLAY_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}")
endif()

configure_file(version.h.in "${CMAKE_CURRENT_BINARY_DIR}/version.h" @ONLY)

set(MUSIC_BRIDGE_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/../build/music-preview/music_preview_dex.hpp")
if(NOT EXISTS "${MUSIC_BRIDGE_HEADER}")
    message(FATAL_ERROR "Run bash mod-assets/music-preview/build-bridge.sh before configuring")
endif()

target_include_directories(${PROJECT_NAME} PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../build/music-preview"
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}
)

# /W4 is too noisy
#target_compile_options(${PROJECT_NAME} PRIVATE /W3)

target_link_libraries(${PROJECT_NAME} PRIVATE
${log-lib}
and64inline
boost_signals2
lzstring
)

target_compile_definitions(${PROJECT_NAME} PRIVATE
    $<$<BOOL:${DEVELOPMENT_BUILD}>:OSGT_QOL_DEVELOPMENT>
    _GLIBCXX_USE_CXX11_ABI=0
)

# Use the browser's actual geometry/editor model with the original client's GNU STL.
# Only syntax/library compatibility changes; never maintain a second geometry model.
set(BROWSER_TOUCH_LAYOUT "${CMAKE_CURRENT_SOURCE_DIR}/../../../reconstructed/include/ui/touch_layout.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${BROWSER_TOUCH_LAYOUT}")
file(READ "${BROWSER_TOUCH_LAYOUT}" BROWSER_LAYOUT)
string(REPLACE "friend bool operator==(const Box&, const Box&) = default;"
    "friend bool operator==(const Box& a, const Box& b) { return a.l == b.l && a.t == b.t && a.r == b.r && a.b == b.b; }"
    BROWSER_LAYOUT "${BROWSER_LAYOUT}")
string(REPLACE "namespace gt::ui {"
    "namespace gt { namespace ui { template<class T> T clamp_value(T v, T lo, T hi) { return std::max(lo, std::min(v, hi)); }"
    BROWSER_LAYOUT "${BROWSER_LAYOUT}")
string(REPLACE "}  // namespace gt::ui" "}} // namespace gt::ui" BROWSER_LAYOUT "${BROWSER_LAYOUT}")
string(REPLACE "std::clamp" "clamp_value" BROWSER_LAYOUT "${BROWSER_LAYOUT}")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/browser_touch_layout.hpp" "${BROWSER_LAYOUT}")

# The browser intentionally uses the recovered 1.93 screen-size PPI table,
# rather than Android 4.03 DisplayMetrics. Copy it without algorithm changes.
set(BROWSER_PPI "${CMAKE_CURRENT_SOURCE_DIR}/../../../reconstructed/include/platform/device_ppi.hpp")
configure_file("${BROWSER_PPI}" "${CMAKE_CURRENT_BINARY_DIR}/browser_device_ppi.hpp" COPYONLY)
