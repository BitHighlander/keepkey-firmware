include(CheckSymbolExists)

# Keep the byte masks in font.c for the bootloader tools and the host OLED
# fixtures. The application and emulator render the same masks at one bit/pixel.
set(board_font font.c)
if(NOT KK_BUILD_BOOTLOADER_TOOLS)
    set(pack_font ${CMAKE_SOURCE_DIR}/scripts/pack-font.py)
    set(font_source ${CMAKE_CURRENT_SOURCE_DIR}/font.c)
    set(board_font ${CMAKE_CURRENT_BINARY_DIR}/font_packed.c)
    add_custom_command(OUTPUT ${board_font}
        COMMAND python3 ${pack_font} ${font_source} ${board_font}
        DEPENDS ${pack_font} ${font_source}
        VERBATIM)
    set_source_files_properties(draw.c PROPERTIES COMPILE_DEFINITIONS KK_PACKED_FONT=1)
endif()

set(sources
    check_bootloader.c
    common.c
    confirm_sm.c
    draw.c
    ${board_font}
    keepkey_board.c
    keepkey_button.c
    keepkey_display.c
    keepkey_flash.c
    keepkey_leds.c
    keepkey_usart.c
    layout.c
    memory.c
    memcmp_s.c
    mmhusr.c
    messages.c
    pin.c
    resources.c
    signatures.c
    supervise.c
    timer.c
    usb.c
    util.c
    variant.c)

check_symbol_exists(strlcpy "string.h" KK_HAVE_STRLCPY)
if(NOT KK_HAVE_STRLCPY)
    set(sources ${sources} strlcpy.c)
endif()

check_symbol_exists(strlcat "string.h" KK_HAVE_STRLCAT)
if(NOT KK_HAVE_STRLCAT)
    set(sources ${sources} strlcat.c)
endif()

if(${KK_EMULATOR})
    set(sources ${sources}
        udp.c)
else()
    set(sources ${sources}
        otp.c
        usb21_standard.c
        webusb.c
        winusb.c
        memcmp_cst.S)
endif()

include_directories(
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_BINARY_DIR}/include
  ${CMAKE_SOURCE_DIR}/deps/crypto/trezor-firmware/crypto
  ${CMAKE_CURRENT_SOURCE_DIR})

add_library(kkboard ${sources})
add_dependencies(kkboard kktransport kktransport.pb)

# Compile the original RLE resources for bootloader and updater builds.
if(NOT KK_BUILD_BOOTLOADER_TOOLS)
    set(pack_confirming ${CMAKE_SOURCE_DIR}/scripts/pack-confirming.py)
    set(hold_source ${CMAKE_CURRENT_SOURCE_DIR}/resources.c)
    set(hold_data ${CMAKE_CURRENT_BINARY_DIR}/confirming_packed.inc)
    add_custom_command(OUTPUT ${hold_data}
        COMMAND python3 ${pack_confirming} ${hold_source} ${hold_data}
        DEPENDS ${pack_confirming} ${hold_source}
        VERBATIM)
    target_sources(kkboard PRIVATE ${hold_data})
    target_include_directories(kkboard PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
    target_compile_definitions(kkboard PRIVATE KK_PACKED_CONFIRMING=1
                                               KK_STACK_DECOYS=1)
endif()

add_library(kkboard.keepkey
    ${CMAKE_CURRENT_SOURCE_DIR}/variant/keepkey/resources.c)
