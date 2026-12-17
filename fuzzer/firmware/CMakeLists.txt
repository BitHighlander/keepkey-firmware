include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/lib/firmware
    ${CMAKE_BINARY_DIR}/include
    ${CMAKE_SOURCE_DIR}/deps/crypto/trezor-firmware/crypto)

set(libraries
    kkfirmware
    kkfirmware.keepkey
    kkboard
    kkboard.keepkey
    kkvariant.keepkey
    kkvariant.salt
    kkboard
    kkemulator
    trezorcrypto
    qrcodegenerator
    SecAESSTM32
    kkrand
    kktransport)

add_executable(fuzz-ripple_decode ripple_decode.cpp)
target_link_libraries(fuzz-ripple_decode ${libraries})

add_executable(fuzz-ctap2_cbor ctap2_cbor.cpp)
target_link_libraries(fuzz-ctap2_cbor ${libraries})
