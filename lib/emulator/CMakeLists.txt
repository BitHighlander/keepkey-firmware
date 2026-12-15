if(${KK_EMULATOR})

  set(sources
      oled.c
      udp.c
      setup.c
      random.c)



  include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/include)

  # The standalone UDP transport uses BSD sockets and is not built on Win32.
  # Windows consumers load only the ring-buffer DLL below.
  if(NOT WIN32)
    add_library(kkemulator ${sources})
  endif()

  # ── Shared library target (libkkemu.dylib / libkkemu.so) ──────────
  if(KK_BUILD_DYLIB)
    set(dylib_sources
        oled.c
        udp.c
        setup.c
        random.c
        ringbuf.c
        libkkemu.c)

    if(NOT KK_HAVE_STRLCPY)
        list(APPEND dylib_sources ${CMAKE_CURRENT_SOURCE_DIR}/../board/strlcpy.c)
    endif()
    if(NOT KK_HAVE_STRLCAT)
        list(APPEND dylib_sources ${CMAKE_CURRENT_SOURCE_DIR}/../board/strlcat.c)
    endif()

    add_library(kkemulator_dylib SHARED ${dylib_sources})
    target_compile_definitions(kkemulator_dylib PRIVATE KKEMU_DYLIB=1)
    target_include_directories(kkemulator_dylib PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/deps/crypto/trezor-firmware/crypto)
    # libkkemu.c runs the firmware event loop on a dedicated thread (POSIX
    # pthreads; Win32 CreateThread under MinGW). Threads::Threads is a no-op on
    # the Win32 path and pulls in -lpthread on POSIX.
    find_package(Threads REQUIRED)
    target_link_libraries(kkemulator_dylib Threads::Threads)
    set_target_properties(kkemulator_dylib PROPERTIES
        OUTPUT_NAME "kkemu"
        POSITION_INDEPENDENT_CODE ON)

    # Link in the defining directory for CMake before 3.13.
    if(WIN32)
      # MinGW needs an archive group for kkrand and trezorcrypto's cycle.
      target_link_libraries(kkemulator_dylib
          -Wl,--start-group ${FIRMWARE_LIBS} -Wl,--end-group bcrypt)
      set_property(TARGET kkemulator_dylib APPEND_STRING PROPERTY LINK_FLAGS
          " -Wl,--export-all-symbols")
    else()
      target_link_libraries(kkemulator_dylib ${FIRMWARE_LIBS})
      if(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "arm64")
        set_property(TARGET kkemulator_dylib APPEND_STRING PROPERTY LINK_FLAGS
            " -Wl,-no_fixup_chains")
      endif()
    endif()
  endif()
endif()
