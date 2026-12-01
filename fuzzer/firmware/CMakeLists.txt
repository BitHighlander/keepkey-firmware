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

add_executable(fuzz-eos_formatName eos_formatName.cpp)
target_link_libraries(fuzz-eos_formatName ${libraries})

add_executable(fuzz-eos_formatAsset eos_formatAsset.cpp)
target_link_libraries(fuzz-eos_formatAsset ${libraries})

add_executable(fuzz-ripple_decode ripple_decode.cpp)
target_link_libraries(fuzz-ripple_decode ${libraries})

add_executable(fuzz-ctap2_cbor ctap2_cbor.cpp)
target_link_libraries(fuzz-ctap2_cbor ${libraries})

# Transaction parsers. Seed corpora: fuzzer/corpus/<parser>/. To fuzz, build
# with clang and libFuzzer, e.g. -DKK_EMULATOR=ON -DKK_BUILD_FUZZERS=ON
# "-DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link,address,undefined" (same for
# CMAKE_CXX_FLAGS), then: bin/fuzz-<parser> fuzzer/corpus/<parser>
# firmware-unit replays the same corpora on every CI run.
if(NOT ${KK_BITCOIN_ONLY})
  foreach(parser hive_parseOperations tron_parseRawTx solana_inspectTx
                 solana_inspectTxWithHostLut)
    add_executable(fuzz-${parser} ${parser}.cpp)
    target_link_libraries(fuzz-${parser} ${libraries})
    if(CMAKE_CXX_FLAGS MATCHES "fuzzer-no-link")
      target_link_libraries(fuzz-${parser} -fsanitize=fuzzer)
    endif()
  endforeach()
endif()
