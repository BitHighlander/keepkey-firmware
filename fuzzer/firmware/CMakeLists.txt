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

# Build with clang and libFuzzer, e.g. -DKK_EMULATOR=ON -DKK_BUILD_FUZZERS=ON
# "-DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link,address,undefined" (same for
# CMAKE_CXX_FLAGS). Transaction parser seeds live in fuzzer/corpus/<parser>/.
set(parsers ctap2_cbor)
if(NOT KK_BITCOIN_ONLY)
  list(APPEND parsers ripple_decode hive_parseOperations tron_parseRawTx
       solana_inspectTx solana_inspectTxWithHostLut)
endif()

foreach(parser IN LISTS parsers)
  add_executable(fuzz-${parser} ${parser}.cpp)
  target_link_libraries(fuzz-${parser} ${libraries})
  if(CMAKE_CXX_FLAGS MATCHES "fuzzer-no-link")
    target_link_libraries(fuzz-${parser} -fsanitize=fuzzer)
  endif()
endforeach()
