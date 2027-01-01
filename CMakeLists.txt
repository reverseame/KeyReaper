cmake_minimum_required(VERSION 3.15)

set(CMAKE_SYSTEM_NAME Windows)
project(KeyReaper VERSION 1.9.0)
set(PROGRAM_NAME "KeyReaper")

set(MSVC True)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

set(SOURCE_BASE_DIR "${CMAKE_SOURCE_DIR}/src")

option(TEST_PROGRAMS "Build extra tools for testing" OFF)

# Output files to bin directory
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(${CMAKE_GENERATOR_PLATFORM} STREQUAL "Win32")
    set(ARCHITECTURE_APPEND "x86")
else()
    set(ARCHITECTURE_APPEND "x64")
endif()

# Optimization flags
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O3")
endif()


## Ease for includes
add_library(common_includes INTERFACE)
add_library(interrogate_include INTERFACE)
target_include_directories(common_includes INTERFACE ${PROJECT_SOURCE_DIR}/include/ntdll)
target_include_directories(common_includes INTERFACE ${PROJECT_SOURCE_DIR}/include/keyreaper)
target_include_directories(interrogate_include INTERFACE ${PROJECT_SOURCE_DIR}/include/interrogate)

# 3rd parties
include(FetchContent)

# JSON library
FetchContent_Declare(
  json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
)
FetchContent_MakeAvailable(json)

FetchContent_Declare(
  cli11_proj
  GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
  GIT_TAG v2.4.2
)
FetchContent_MakeAvailable(cli11_proj)

FetchContent_Declare(
    tomlplusplus
    GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
    GIT_TAG        v3.4.0
)
FetchContent_MakeAvailable(tomlplusplus)

FetchContent_Declare(
    nng
    GIT_REPOSITORY https://github.com/nanomsg/nng.git
    GIT_TAG        v1.10.1
)
FetchContent_MakeAvailable(nng)
target_include_directories(common_includes INTERFACE ${nng_SOURCE_DIR}/include)

# BearSSL (MIT): only the elliptic-curve point multiplication of P-256/P-384/P-521 (ec_prime_i31) and Curve25519
# (ec_c25519_i31) and the i31 integer arithmetic, for the public-point check of the CNG scanner (src/ecc_check.cc).
FetchContent_Declare(
    bearssl
    GIT_REPOSITORY https://www.bearssl.org/git/BearSSL
    GIT_TAG        7bea48e5e850ab4cafbe68d3765cdaba13a86d6f
)
FetchContent_MakeAvailable(bearssl)
set(BEARSSL_SOURCES
    codec/ccopy.c
    ec/ec_prime_i31.c ec/ec_c25519_i31.c ec/ec_secp256r1.c ec/ec_secp384r1.c ec/ec_secp521r1.c
    int/i31_add.c int/i31_bitlen.c int/i31_decmod.c int/i31_decode.c int/i31_decred.c int/i31_encode.c
    int/i31_iszero.c int/i31_modpow.c int/i31_montmul.c int/i31_muladd.c int/i31_ninv31.c int/i31_rshift.c
    int/i31_sub.c int/i31_tmont.c int/i32_div32.c
)
list(TRANSFORM BEARSSL_SOURCES PREPEND "${bearssl_SOURCE_DIR}/src/")
add_library(bearssl_ec STATIC ${BEARSSL_SOURCES})
target_include_directories(bearssl_ec PUBLIC ${bearssl_SOURCE_DIR}/inc PRIVATE ${bearssl_SOURCE_DIR}/src)

# TitanEngine
set(TITAN_ENGINE_DIR "${CMAKE_SOURCE_DIR}/TitanEngine")
set(TITAN_ENGINE_DLL "${TITAN_ENGINE_DIR}/TitanEngine_${ARCHITECTURE_APPEND}.dll")
set(TITAN_ENGINE_LIB "${TITAN_ENGINE_DIR}/TitanEngine_${ARCHITECTURE_APPEND}.lib")
include_directories(${TITAN_ENGINE_DIR})

### Binaries #############

set(EXECUTABLE_NAME "KeyReaper")

# Commit of the sources, for --version and the run record: the first line of the file COMMIT when present (the
# build scripts write it, since they build from a copy without .git), otherwise git rev-parse HEAD.
set(KR_COMMIT "unknown")
if(EXISTS "${CMAKE_SOURCE_DIR}/COMMIT")
    file(STRINGS "${CMAKE_SOURCE_DIR}/COMMIT" KR_COMMIT LIMIT_COUNT 1)
else()
    find_package(Git QUIET)
    if(GIT_FOUND)
        execute_process(COMMAND ${GIT_EXECUTABLE} rev-parse HEAD WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
                        OUTPUT_VARIABLE KR_COMMIT_GIT OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
                        RESULT_VARIABLE KR_COMMIT_RC)
        if(KR_COMMIT_RC EQUAL 0 AND KR_COMMIT_GIT)
            set(KR_COMMIT "${KR_COMMIT_GIT}")
        endif()
    endif()
endif()
message(STATUS "KeyReaper commit: ${KR_COMMIT}")

# Set version number
configure_file(
    ${SOURCE_BASE_DIR}/main.cc
    ${CMAKE_CURRENT_BINARY_DIR}/main.cc
    @ONLY
)

add_executable(${EXECUTABLE_NAME}
    ${SOURCE_BASE_DIR}/config.cc
    ${SOURCE_BASE_DIR}/program_result.cc
    ${SOURCE_BASE_DIR}/key.cc
    ${SOURCE_BASE_DIR}/interrogate/aes.cc
    ${SOURCE_BASE_DIR}/scanners.cc
    ${SOURCE_BASE_DIR}/cng_scanner.cc
    ${SOURCE_BASE_DIR}/blob_scanner.cc
    ${SOURCE_BASE_DIR}/ecc_check.cc
    ${SOURCE_BASE_DIR}/key_scanner.cc
    ${SOURCE_BASE_DIR}/injection/custom_ipc.cc
    ${SOURCE_BASE_DIR}/injection/injector.cc
    ${SOURCE_BASE_DIR}/process_capturer.cc
    ${SOURCE_BASE_DIR}/minidump.cc
    ${CMAKE_CURRENT_BINARY_DIR}/main.cc
)

# Link nlohmann/json to your executable
target_link_libraries(${EXECUTABLE_NAME} PRIVATE nng nlohmann_json CLI11::CLI11 tomlplusplus::tomlplusplus interrogate_include common_includes bearssl_ec ${TITAN_ENGINE_LIB})
# Executable output
set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME "${EXECUTABLE_NAME}_${ARCHITECTURE_APPEND}")
# TitanEngine DLL dependency
add_custom_command(TARGET ${EXECUTABLE_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    ${TITAN_ENGINE_DLL}
    ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/$<CONFIG>/TitanEngine.dll
)

# --- Injected DLL -----------------
set(LIBRARY_NAME "injectable_server")
add_library(${LIBRARY_NAME} SHARED
    ${SOURCE_BASE_DIR}/program_result.cc
    ${SOURCE_BASE_DIR}/cryptoapi.cc
    ${SOURCE_BASE_DIR}/injection/custom_ipc.cc
    ${SOURCE_BASE_DIR}/injection/cryptoapi_key_exporter.cc
)
target_link_libraries(${LIBRARY_NAME} PRIVATE nng common_includes)
set_target_properties(${LIBRARY_NAME} PROPERTIES OUTPUT_NAME "${LIBRARY_NAME}_${ARCHITECTURE_APPEND}")


if(TEST_PROGRAMS)
    set(EXECUTABLE_NAME "ransy")
    add_executable(${EXECUTABLE_NAME}
        ${SOURCE_BASE_DIR}/key.cc
        ${SOURCE_BASE_DIR}/cryptoapi.cc
        ${SOURCE_BASE_DIR}/program_result.cc
        ${SOURCE_BASE_DIR}/custom-ransomware/basic-ransomware.cc
    )
    target_link_libraries(${EXECUTABLE_NAME} PRIVATE nlohmann_json common_includes )
    set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME "${EXECUTABLE_NAME}_${ARCHITECTURE_APPEND}")

    set(EXECUTABLE_NAME "ransy_decryptor")
    add_executable(${EXECUTABLE_NAME}
        ${SOURCE_BASE_DIR}/key.cc
        ${SOURCE_BASE_DIR}/program_result.cc
        ${SOURCE_BASE_DIR}/decryptors/PoCDcryptor/poc-decryptor.cc
    )
    target_link_libraries(${EXECUTABLE_NAME} PRIVATE nlohmann_json CLI11::CLI11 common_includes)
    set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME "${EXECUTABLE_NAME}_${ARCHITECTURE_APPEND}")

    # --- Cryptography: Next Generation Dummy Ransomware -----
    set(EXECUTABLE_NAME "next_gen_ransy")
    add_executable(${EXECUTABLE_NAME}
        ${SOURCE_BASE_DIR}/custom-ransomware/basic-CNG-ransomware.cc
    )
    target_link_libraries(${EXECUTABLE_NAME} PRIVATE common_includes)
    set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME "${EXECUTABLE_NAME}_${ARCHITECTURE_APPEND}")

    # --- Test Injector ----------------
    set(EXECUTABLE_NAME "injector")
    add_executable(${EXECUTABLE_NAME}
        ${SOURCE_BASE_DIR}/program_result.cc
        ${SOURCE_BASE_DIR}/injection/custom_ipc.cc
        ${SOURCE_BASE_DIR}/injection/injector_program.cc
    )
    target_link_libraries(${EXECUTABLE_NAME} PRIVATE nng common_includes)
    set_target_properties(${EXECUTABLE_NAME} PROPERTIES OUTPUT_NAME "${EXECUTABLE_NAME}_${ARCHITECTURE_APPEND}")
endif()