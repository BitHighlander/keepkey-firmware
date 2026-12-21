set(sources
    app_confirm.c
    app_layout.c
    authenticator.c
    bip85.c
    coins.c
    crypto.c
    ctap2.c
    ctap2_cbor.c
    dice_input.c
    fsm.c
    home_sm.c
    passphrase_sm.c
    pin_sm.c
    policy.c
    recovery_cipher.c
    reset.c
    signing.c
    storage.c
    tiny-json.c
    transaction.c
    txin_check.c
    u2f.c)

# Non-Bitcoin coin families -- excluded from the bitcoin-only image.
if(NOT ${KK_BITCOIN_ONLY})
  list(APPEND sources
      eip712.c
      eip712_stream.c
      ethereum.c
      digidollar.c
      near_swap.c
      ethereum_contracts.c
      erc7730_abi.c
      erc7730_abi_stream.c
      erc7730_catalog.c
      erc7730_condition.c
      erc7730_capabilities.c
      erc7730_field.c
      erc7730_format.c
      erc7730_program.c
      erc7730_settle.c
      erc7730_tx.c
      erc7730_workflow.c
      safe_batch.c
      ethereum_contracts/makerdao.c
      ethereum_contracts/saproxy.c
      ethereum_contracts/zxappliquid.c
      ethereum_contracts/thortx.c
      ethereum_contracts/zxliquidtx.c
      ethereum_contracts/zxtransERC20.c
      ethereum_contracts/zxswap.c
      ethereum_tokens.c
      clearsign_root.c
      signed_metadata.c
      contact_book.c
      uniswap_ur.c
      uniswap_v3_path.c
      mayachain.c
      nano.c
      osmosis.c
      ripple.c
      ripple_base58.c
      signtx_tendermint.c
      solana.c
      solana_review.c
      solana_swap.c
      solana_jupiter.c
      hive.c
      tron.c
      ton.c
      tendermint.c
      thorchain.c)
endif()

# Zcash shielded/Orchard engine -- transparent Zcash needs none of this.
if(${KK_ZCASH_PRIVACY})
  list(APPEND sources zcash.c)
  # Match the portable ChaCha context layout in deps/crypto. Its public
  # rfc7539.h also includes ecrypt-config.h, whose SSE/MMX alignment headers
  # are unavailable in the emulator image's clang toolchain.
  set_source_files_properties(zcash.c
      PROPERTIES COMPILE_OPTIONS "-U__SSE__;-U__MMX__")
endif()

# Monero signing crypto (BP+ prover, CLSAG signer), full builds only.
if(KK_MONERO)
  list(APPEND sources
      monero/crypto_bpp.c
      monero/crypto_clsag.c
      monero/crypto_hedge.c
      monero/crypto_rng.c)
endif()

# Monero: full builds only. The Monero sources need the trezor-crypto Monero
# primitives, which are compiled only with USE_MONERO=1.
if(${KK_MONERO})
  list(APPEND sources monero.c monero_key_image.c monero_tx.c)
  set_source_files_properties(monero.c monero_key_image.c monero_tx.c
      PROPERTIES COMPILE_OPTIONS "-UUSE_MONERO;-DUSE_MONERO=1;-U__SSE__;-U__MMX__")
endif()

# The CONFIDENTIAL arena that Zcash and Monero share.
if(${KK_ZCASH_PRIVACY} OR ${KK_MONERO})
  list(APPEND sources signing_session.c)
endif()

configure_file("${CMAKE_CURRENT_SOURCE_DIR}/scm_revision.h.in"
               "${CMAKE_CURRENT_BINARY_DIR}/scm_revision.h" @ONLY)

include_directories(
  ${CMAKE_BINARY_DIR}/include
  ${CMAKE_SOURCE_DIR}/deps/crypto/trezor-firmware/crypto
  ${CMAKE_SOURCE_DIR}/lib/firmware
  ${CMAKE_CURRENT_BINARY_DIR})

add_library(kkfirmware ${sources})

add_dependencies(kkfirmware kktransport.pb trezorcrypto qrcodegenerator ethereum_tokens.def)

set(ETHEREUM_TOKENS ${CMAKE_BINARY_DIR}/include/keepkey/firmware/ethereum_tokens)
set(UNISWAP_TOKENS ${CMAKE_BINARY_DIR}/include/keepkey/firmware/uniswap_tokens)
set(TRON_TOKENS ${CMAKE_BINARY_DIR}/include/keepkey/firmware/tron_tokens)

add_custom_target(ethereum_tokens.def
  BYPRODUCTS ${UNISWAP_TOKENS}.tmp ${ETHEREUM_TOKENS}.def ${UNISWAP_TOKENS}.def ${TRON_TOKENS}.def
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/include/keepkey/firmware
  # 7.16 (D-014): stablecoins plus what coins[] and the fixtures need; the long
  # tail is named by signed ClearSign metadata instead of flash.
  COMMAND python3 ${CMAKE_SOURCE_DIR}/deps/python-keepkey/keepkeylib/eth/ethereum_tokens.py ${ETHEREUM_TOKENS}.def --profile priority-only
  # The Uniswap list keeps its full 7.16.0 selection (WETH, WBTC, LINK, UNI,
  # ...): 7.17 must name every token 7.16.0 named.
  COMMAND python3 ${CMAKE_SOURCE_DIR}/deps/python-keepkey/keepkeylib/eth/uniswap_tokens.py ${UNISWAP_TOKENS}.tmp
  # Both tables land in one tokens[] array: store each (chain, address) once.
  COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/dedupe-token-def.py
          ${ETHEREUM_TOKENS}.def ${UNISWAP_TOKENS}.tmp
  COMMAND ${CMAKE_COMMAND} -E copy_if_different ${UNISWAP_TOKENS}.tmp ${UNISWAP_TOKENS}.def
  COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/tron_tokens.py
          ${CMAKE_SOURCE_DIR}/scripts/tron_tokens.json ${TRON_TOKENS}.def
  COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/verify-token-def.py
          ${ETHEREUM_TOKENS}.def ${UNISWAP_TOKENS}.def ${TRON_TOKENS}.def
  COMMENT "Generating and verifying firmware token tables")

add_library(kkfirmware.keepkey variant/keepkey/resources.c)
