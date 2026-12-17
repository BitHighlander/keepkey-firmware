# Keep the pinned implementation and word ordering. Build the re-packed
# translation unit in the build tree so the submodule stays pristine.
set(crypto_dir "${CMAKE_CURRENT_SOURCE_DIR}/trezor-firmware/crypto")
if(NOT KK_BITCOIN_ONLY)
  # 1Click uses Ed25519 verification on the ARM device. Use the pinned
  # library's small-window verification path instead of pulling a 3,840-byte
  # public basepoint table into flash. This option only affects the public
  # double-scalar multiplication, not secret-key signing or key derivation.
  set_property(SOURCE trezor-firmware/crypto/ed25519-donna/ed25519-donna-impl-base.c
               APPEND PROPERTY COMPILE_DEFINITIONS ED25519_NO_PRECOMP)
endif()
set(bip39_src "${CMAKE_CURRENT_BINARY_DIR}/bip39_packed.c")
add_custom_command(
    OUTPUT "${bip39_src}"
    COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/pack_bip39.py"
            "${crypto_dir}" "${bip39_src}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/pack_bip39.py"
            "${crypto_dir}/bip39.c" "${crypto_dir}/bip39_english.c"
    VERBATIM)

set(sources
    "${bip39_src}"
    trezor-firmware/crypto/hmac.c
    trezor-firmware/crypto/hmac_drbg.c
    trezor-firmware/crypto/sha2.c
    trezor-firmware/crypto/base32.c
    trezor-firmware/crypto/hasher.c
    #trezor-firmware/crypto/tools/bip39bruteforce.c
    #trezor-firmware/crypto/tools/mktable.c
    #trezor-firmware/crypto/tools/xpubaddrgen.c
    trezor-firmware/crypto/rand.c
    trezor-firmware/crypto/rc4.c
    trezor-firmware/crypto/blake256.c
    trezor-firmware/crypto/cash_addr.c
    trezor-firmware/crypto/curves.c
    trezor-firmware/crypto/rfc6979.c
    trezor-firmware/crypto/ed25519-donna/curve25519-donna-scalarmult-base.c
    trezor-firmware/crypto/ed25519-donna/ed25519-donna-32bit-tables.c
    trezor-firmware/crypto/ed25519-donna/ed25519.c
    trezor-firmware/crypto/ed25519-donna/curve25519-donna-helpers.c
    trezor-firmware/crypto/ed25519-donna/ed25519-blake2b.c
    trezor-firmware/crypto/ed25519-donna/ed25519-keccak.c
    trezor-firmware/crypto/ed25519-donna/ed25519-sha3.c
    trezor-firmware/crypto/ed25519-donna/ed25519-donna-basepoint-table.c
    trezor-firmware/crypto/ed25519-donna/modm-donna-32bit.c
    trezor-firmware/crypto/ed25519-donna/curve25519-donna-32bit.c
    trezor-firmware/crypto/ed25519-donna/ed25519-donna-impl-base.c
    trezor-firmware/crypto/nem.c
    trezor-firmware/crypto/nano.c
    #trezor-firmware/crypto/tests/test_check.c
    #trezor-firmware/crypto/tests/test_openssl.c
    #trezor-firmware/crypto/tests/test_speed.c
    trezor-firmware/crypto/secp256k1.c
    trezor-firmware/crypto/bip340.c
    trezor-firmware/crypto/bignum.c
    trezor-firmware/crypto/segwit_addr.c
    trezor-firmware/crypto/ripemd160.c
    trezor-firmware/crypto/nist256p1.c
    #trezor-firmware/crypto/monero/serialize.c
    #trezor-firmware/crypto/monero/range_proof.c
    #trezor-firmware/crypto/monero/xmr.c
    #trezor-firmware/crypto/monero/base58.c
    trezor-firmware/crypto/memzero.c
    trezor-firmware/crypto/blake2b.c
    trezor-firmware/crypto/script.c
    trezor-firmware/crypto/bip32.c
    trezor-firmware/crypto/address.c
    trezor-firmware/crypto/blake2s.c
    trezor-firmware/crypto/sha3.c
    trezor-firmware/crypto/base58.c
    trezor-firmware/crypto/ecdsa.c
    trezor-firmware/crypto/pbkdf2.c
    trezor-firmware/crypto/aes/aeskey.c
    trezor-firmware/crypto/aes/aescrypt.c
    trezor-firmware/crypto/aes/aes_modes.c
    #trezor-firmware/crypto/aes/aestst.c
    trezor-firmware/crypto/aes/aestab.c)

# Pallas/Orchard curve arithmetic (~2.4k LOC) -- only the Zcash shielded engine
# uses it. Excluded from the default and bitcoin-only images.
if(${KK_ZCASH_PRIVACY})
  list(APPEND sources
      trezor-firmware/crypto/pallas.c
      trezor-firmware/crypto/pallas_ct.c
      trezor-firmware/crypto/pallas_sinsemilla.c
      trezor-firmware/crypto/pallas_swu.c
      trezor-firmware/crypto/redpallas.c
      trezor-firmware/crypto/zcash_zip316.c)
endif()

# Monero primitives (full builds only): keys, base58 addresses, varints.
# range_proof.c (Borromean proofs, unchecked xmr_random_scalar draws) is not
# used.
if(${KK_MONERO})
  list(APPEND sources
      trezor-firmware/crypto/monero/base58.c
      trezor-firmware/crypto/monero/serialize.c
      trezor-firmware/crypto/monero/xmr.c)
endif()

# AEAD_CHACHA20_POLY1305: the Orchard note-ciphertext check, and Monero's
# encrypted key images.
if(${KK_ZCASH_PRIVACY} OR ${KK_MONERO})
  list(APPEND sources
      trezor-firmware/crypto/chacha20poly1305/chacha_merged.c
      trezor-firmware/crypto/chacha20poly1305/chacha20poly1305.c
      trezor-firmware/crypto/chacha20poly1305/poly1305-donna.c
      trezor-firmware/crypto/chacha20poly1305/rfc7539.c)
  # ecrypt-config.h uses SSE/MMX types only to pick an alignment type, and the
  # emulator image's clang lacks <xmmintrin.h>. Build portably (MAXT = long,
  # as on ARM).
  set_source_files_properties(
      trezor-firmware/crypto/chacha20poly1305/chacha_merged.c
      trezor-firmware/crypto/chacha20poly1305/chacha20poly1305.c
      trezor-firmware/crypto/chacha20poly1305/poly1305-donna.c
      trezor-firmware/crypto/chacha20poly1305/rfc7539.c
      PROPERTIES COMPILE_OPTIONS "-U__SSE__;-U__MMX__")
endif()


include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/trezor-firmware/crypto
  ${CMAKE_CURRENT_SOURCE_DIR}/trezor-firmware/crypto/ed25519-donna
  ${OPENSSL_INCLUDE_DIR})


add_library(trezorcrypto ${sources})

# The Monero sources, and the ed25519-donna helper they call, are compiled
# only with USE_MONERO=1.
if(${KK_MONERO})
  target_compile_options(trezorcrypto PRIVATE -UUSE_MONERO -DUSE_MONERO=1)
endif()
