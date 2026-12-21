# Only tests that build against BOTH firmware variants belong here. The
# multi-chain suites are appended below under NOT KK_BITCOIN_ONLY -- the merge
# had leaked seven of them (binance, coins, cosmos, ethereum, nano, ripple,
# solana) into this unconditional list as well, so the bitcoin-only build
# compiled them anyway and died on ethereum_address_checksum, which is compiled
# out of that image. recovery.cpp was also listed twice.
set(sources
    app_confirm.cpp
    block13_confirmation.cpp
    block13_entropy.cpp
    block13_progress.cpp
    nanopb_bounds.cpp
    authenticator.cpp
    confirm_test_utils.cpp
    crypto_cleanup.cpp
    fsm.cpp
    dice.cpp
    recovery.cpp
    recovery_review_probe.c
    review_handlers.cpp
    rng_health.cpp
    setup_ux.cpp
    setup_ceremony.cpp
    reset_policy_probe.c
    signing.cpp
    storage.cpp
    storage_cipher_probe.c
    storage_passphrase.cpp
    test_board.cpp
    transaction.cpp
    udp_probe.c
    usb_rx.cpp
    messages_probe.c
    usb_callbacks.cpp
    u2f.cpp
    ctap2.cpp
    ctap2_cbor.cpp
    seed_display.cpp)

# Coin/token unit tests exercise handlers/helpers that are compiled out of the
# bitcoin-only firmware; they only build against a full-feature firmware.
if(NOT ${KK_BITCOIN_ONLY})
  list(APPEND sources
      coins.cpp
      cosmos.cpp
      digidollar.cpp
      eip712.cpp
      ethereum.cpp
      near_swap_probe.c
      hive_transfer.cpp
      eip712_stream.cpp
      review_integer.cpp
      mayachain.cpp
      memo_property.cpp
      nano.cpp
      osmosis.cpp
      ripple.cpp
      clearsign_root.cpp
      signed_metadata.cpp
      uniswap_ur.cpp
      uniswap_ur_velo.cpp
      uniswap_v3_path.cpp
      uniswap_ur_oracle.c
      erc7730_abi.cpp
      erc7730_abi_stream.cpp
      erc7730_catalog.cpp
      erc7730_condition.cpp
      erc7730_field.cpp
      erc7730_format.cpp
      erc7730_program.cpp
      erc7730_settle.cpp
      erc7730_tx.cpp
      erc7730_workflow.cpp
      safe_batch.cpp
      solana.cpp
      solana_bundle.cpp
      solana_replay.cpp
      thorchain.cpp
      tron.cpp
      ton.cpp
      hive.cpp
      contact_book.cpp)

  # Use the original wire bytes in native tests. Reuse the two captured
  # parser fixtures and track every input for incremental builds.
  function(solana_message symbol path)
    get_filename_component(file "${path}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${file}")
    file(READ "${file}" hex HEX)
    set("${symbol}" "${hex}" PARENT_SCOPE)
  endfunction()
  set(solana_corpus "${CMAKE_SOURCE_DIR}/fuzzer/corpus/solana_inspectTx")
  solana_message(kJupiterSolUsdcV0Hex "${solana_corpus}/jupiter_sol_usdc_v0.bin")
  solana_message(kPyusdTransferHex "${solana_corpus}/pyusd_token2022_transfer.bin")
  solana_message(kUncheckedTransfer "solana_vectors/unchecked_transfer.bin")
  solana_message(kToken2022Transfer "solana_vectors/token2022_transfer.bin")
  solana_message(kSeededStake "solana_vectors/seeded_stake.bin")
  solana_message(kV1ActionTransferHex "solana_vectors/v1_action_transfer.bin")
  solana_message(kV1EmptyHex "solana_vectors/v1_empty.bin")
  solana_message(kV1TransferHex "solana_vectors/v1_transfer.bin")
  solana_message(kV1TwoSignersHex "solana_vectors/v1_two_signers.bin")
  solana_message(kJupiterSetup "solana_vectors/jupiter_setup.bin")
  solana_message(kJupiterExisting "solana_vectors/jupiter_existing.bin")
  solana_message(kJupiterReverse "solana_vectors/jupiter_reverse.bin")
  solana_message(kRaydiumRequest "solana_vectors/raydium_request.bin")
  solana_message(kRaydiumReverse "solana_vectors/raydium_reverse.bin")
  foreach(kind real v1 swap)
    configure_file(solana_${kind}_vectors.h.in solana_${kind}_vectors.h @ONLY)
  endforeach()

  # Native and Python tests share the corpus in the pinned Python dependency.
  # Generate into the build tree, with an explicit dependency for parallel builds.
  find_program(EIP712_PYTHON_EXECUTABLE NAMES python3)
  if(NOT EIP712_PYTHON_EXECUTABLE)
    message(FATAL_ERROR "Python 3 is required to generate the EIP-712 test corpus")
  endif()
  set_property(SOURCE near_swap_probe.c APPEND PROPERTY INCLUDE_DIRECTORIES
               "${CMAKE_BINARY_DIR}/lib/firmware")
  set(near_orders "${CMAKE_SOURCE_DIR}/deps/python-keepkey/tests/fixtures/near-swap-orders.json")
  set(near_inc "${CMAKE_CURRENT_BINARY_DIR}/generated/near_swap.inc")
  add_custom_command(OUTPUT "${near_inc}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/generated"
      COMMAND "${EIP712_PYTHON_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/near_swap_gen.py"
              "${near_orders}" "${near_inc}"
      DEPENDS near_swap_gen.py "${near_orders}" VERBATIM)
  set_property(SOURCE fsm.cpp APPEND PROPERTY OBJECT_DEPENDS "${near_inc}")
  set(eip712_corpus_json
      "${CMAKE_SOURCE_DIR}/deps/python-keepkey/tests/eip712_corpus.json")
  set(eip712_corpus_inc
      "${CMAKE_CURRENT_BINARY_DIR}/generated/eip712_corpus.inc")
  add_custom_command(
      OUTPUT "${eip712_corpus_inc}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory
              "${CMAKE_CURRENT_BINARY_DIR}/generated"
      COMMAND "${EIP712_PYTHON_EXECUTABLE}"
              "${CMAKE_CURRENT_SOURCE_DIR}/eip712_corpus_gen.py"
              --output "${eip712_corpus_inc}"
      DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/eip712_corpus_gen.py"
              "${eip712_corpus_json}"
      VERBATIM)
  list(APPEND sources "${eip712_corpus_inc}")
  set_property(SOURCE eip712_stream.cpp APPEND PROPERTY OBJECT_DEPENDS
               "${eip712_corpus_inc}")
else()
  list(APPEND sources bitcoin_only.cpp)
endif()

# Monero signing crypto. monero_test_rng.c replaces the module's RNG entry
# point in this binary only (see lib/firmware/monero/crypto_rng.c).
if(${KK_MONERO})
  list(APPEND sources monero_crypto.cpp monero_test_rng.c)
endif()

# monero.cpp checks the Monero engine against Monero Core fixtures, generated
# into the build tree from the committed public reference cases.
if(${KK_MONERO})
  find_program(MONERO_PYTHON_EXECUTABLE NAMES python3)
  if(NOT MONERO_PYTHON_EXECUTABLE)
    message(FATAL_ERROR "Python 3 is required to generate the Monero fixtures")
  endif()
  set(monero_reference_json
      "${CMAKE_CURRENT_SOURCE_DIR}/monero_reference.json")
  set(monero_vectors_h "${CMAKE_CURRENT_BINARY_DIR}/generated/monero_core_vectors.h")
  add_custom_command(
      OUTPUT "${monero_vectors_h}"
      COMMAND "${CMAKE_COMMAND}" -E make_directory
              "${CMAKE_CURRENT_BINARY_DIR}/generated"
      COMMAND "${MONERO_PYTHON_EXECUTABLE}" -I
              "${CMAKE_CURRENT_SOURCE_DIR}/monero_vectors_gen.py"
              --input "${monero_reference_json}" --output "${monero_vectors_h}"
      DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/monero_vectors_gen.py"
              "${monero_reference_json}"
      VERBATIM)
  list(APPEND sources monero.cpp monero_probe.c "${monero_vectors_h}")
  set_property(SOURCE monero.cpp APPEND PROPERTY OBJECT_DEPENDS
               "${monero_vectors_h}")
  # monero_tx.cpp drives the streamed signer; monero_tx_vectors.h holds the
  # digests of the transactions Monero Core verified
  # (monero_tx_vectors_gen.sh).
  list(APPEND sources monero_tx.cpp monero_tx_probe.c
      monero_tx_session_probe.c monero_key_image_session_probe.c)
  set_property(SOURCE monero_tx.cpp APPEND PROPERTY OBJECT_DEPENDS
               "${monero_vectors_h}")
  set_source_files_properties(monero_probe.c monero_tx_probe.c
      monero_tx_session_probe.c monero_key_image_session_probe.c
      PROPERTIES COMPILE_OPTIONS
      "-UUSE_MONERO;-DUSE_MONERO=1;-U__SSE__;-U__MMX__")
endif()

# zcash.cpp exercises the Orchard engine (lib/firmware/zcash.c), which is only
# compiled into kkfirmware when the privacy flag is on.
if(${KK_ZCASH_PRIVACY})
  list(APPEND sources zcash.cpp)
endif()

# The parser fuzz targets, each with its entry point renamed, replayed over
# fuzzer/corpus by parser_fuzz_replay.cpp. Plus regression tests for behavior
# those parsers had no test for.
if(NOT ${KK_BITCOIN_ONLY})
  foreach(parser hive_parseOperations tron_parseRawTx solana_inspectTx
                 solana_inspectTxWithHostLut)
    set(harness ${CMAKE_SOURCE_DIR}/fuzzer/firmware/${parser}.cpp)
    list(APPEND sources ${harness})
    set_property(SOURCE ${harness} APPEND PROPERTY COMPILE_DEFINITIONS
                 LLVMFuzzerTestOneInput=kk_fuzz_${parser})
  endforeach()
  list(APPEND sources parser_fuzz_replay.cpp hive_regressions.cpp
       solana_key_limits.cpp)
  set_property(SOURCE parser_fuzz_replay.cpp APPEND PROPERTY
               COMPILE_DEFINITIONS
               KK_FUZZ_CORPUS_DIR="${CMAKE_SOURCE_DIR}/fuzzer/corpus")
endif()

include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/lib/firmware
    ${CMAKE_BINARY_DIR}/include
    ${CMAKE_SOURCE_DIR}/deps/crypto/trezor-firmware/crypto)

add_executable(firmware-unit ${sources})
# Real Base Universal Router calls for the streaming decoder's differential
# test (scripts/uniswap/gen_ur_vectors.py pack).
target_compile_definitions(firmware-unit PRIVATE
    UR_SAMPLE_PATH="${CMAKE_CURRENT_SOURCE_DIR}/uniswap_ur_sample.bin"
    UR_EXPECTED_PATH="${CMAKE_CURRENT_SOURCE_DIR}/uniswap_ur_expected.txt")
target_include_directories(firmware-unit PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(firmware-unit
    gmock_main
    kkfirmware
    kkfirmware.keepkey
    kkboard
    kkboard.keepkey
    kkvariant.keepkey
    kkvariant.salt
    kkboard
    trezorcrypto
    qrcodegenerator
    SecAESSTM32
    kkrand
    kkemulator
    kktransport)

# Exercise the Zcash address display (paged address + QR) on its own,
# independent of KK_ZCASH_PRIVACY and the Zcash signing handlers.
if(NOT KK_BITCOIN_ONLY)
  add_executable(zcash-display-unit
      zcash_display.cpp zcash_display_confirm_probe.c zcash_display_layout_probe.c
      confirm_test_utils.cpp test_board.cpp udp_probe.c)
  get_target_property(FIRMWARE_TEST_LIBS firmware-unit LINK_LIBRARIES)
  target_link_libraries(zcash-display-unit ${FIRMWARE_TEST_LIBS})
endif()
